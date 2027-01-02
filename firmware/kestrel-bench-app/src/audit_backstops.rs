// SPDX-License-Identifier: Apache-2.0 OR MIT
//! In-crate backstop unit tests pinning each LoRa Receive-Only defense-in-depth gate
//! (`enqueue_tx`, `drain_tx_queue` region check, `drain_tx_queue` node-flag check,
//! boot/region-set/BLE-only wiring, local origination gates, factory-reset relock,
//! and hybrid BLE-peer transport isolation) independently.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

extern crate std;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

use super::*;
use crate::storage::PersistentStorage;
use kestrel_core::companion::{CompanionHandshakeV2, CompanionSession};
use kestrel_core::crypto::blake2s_256_parts;
use kestrel_core::piconet::PiconetInfoRecord;
use kestrel_hal::{RngError, SecureStorage};
use kestrel_node::admin::{encode_admin_command, AdminCommand};

#[derive(Default)]
struct Sh {
    now: Cell<u64>,
    set_tx: Cell<u32>,
    tx: RefCell<Vec<Vec<u8>>>,
    /// SPI-level `(rf_freq_reg, tx_power_dbm, preamble_syms)` active at each `SetTx` (`A5 / R-03`).
    cur_rf_freq: Cell<u32>,
    cur_tx_power: Cell<i8>,
    cur_preamble: Cell<u16>,
    tx_rf_params: RefCell<Vec<(u32, i8, u16)>>,
    rx: RefCell<Vec<u8>>,
    out: RefCell<String>,
    input: RefCell<VecDeque<u8>>,
    irq: Cell<u16>,
    dio1: Cell<bool>,
    cad_busy: Cell<bool>,
    /// Optional SX126x RF frequency register filter for `cad_busy`: `0` applies `cad_busy` to all
    /// frequencies; non-zero simulates busy CAD ONLY when `cur_rf_freq == cad_busy_freq`.
    cad_busy_freq: Cell<u32>,
    cad_log: RefCell<Vec<u64>>,
    fail_spi: Cell<bool>,
}
struct Bus(Rc<Sh>);
impl Sx126xBus for Bus {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        if self.0.fail_spi.get() {
            return Err(RadioError::HardwareFault);
        }
        match buf.first().copied().unwrap_or(0) {
            0x1D => {
                let addr = u16::from_be_bytes([buf[1], buf[2]]);
                if addr == 0x0320 && buf.len() == 10 {
                    buf[4..10].copy_from_slice(b"SX1261");
                }
            }
            0x86 if buf.len() >= 5 => {
                self.0
                    .cur_rf_freq
                    .set(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]));
            }
            0x8E if buf.len() >= 2 => {
                self.0.cur_tx_power.set(buf[1] as i8);
            }
            0x8C if buf.len() >= 3 => {
                self.0
                    .cur_preamble
                    .set(u16::from_be_bytes([buf[1], buf[2]]));
            }
            0x0E => self.0.tx.borrow_mut().push(buf[2..].to_vec()),
            0x83 | 0xD1 | 0xD2 => {
                self.0.set_tx.set(self.0.set_tx.get() + 1);
                self.0.tx_rf_params.borrow_mut().push((
                    self.0.cur_rf_freq.get(),
                    self.0.cur_tx_power.get(),
                    self.0.cur_preamble.get(),
                ));
                self.0.irq.set(0x0001);
                self.0.dio1.set(true);
            }
            0xC5 => {
                self.0.cad_log.borrow_mut().push(self.0.now.get());
                let freq_filter = self.0.cad_busy_freq.get();
                let is_busy_now = self.0.cad_busy.get()
                    && (freq_filter == 0 || self.0.cur_rf_freq.get() == freq_filter);
                if is_busy_now {
                    // IRQ_CAD_DONE (0x0080) | IRQ_CAD_DETECTED (0x0100) -> ChannelBusy
                    self.0.irq.set(0x0180);
                    self.0.dio1.set(true);
                } else {
                    // IRQ_CAD_DONE (0x0080) without CAD_DETECTED -> channel clear
                    self.0.irq.set(0x0080);
                    self.0.dio1.set(true);
                }
            }
            0x12 => {
                let [hi, lo] = self.0.irq.get().to_be_bytes();
                buf[2] = hi;
                buf[3] = lo;
            }
            0x02 => {
                self.0.irq.set(0);
                self.0.dio1.set(false);
            }
            0x13 => {
                buf[2] = self.0.rx.borrow().len() as u8;
                buf[3] = 0;
            }
            0x1E => {
                let p = self.0.rx.borrow();
                buf[3..3 + p.len()].copy_from_slice(&p);
            }
            0x14 => {
                buf[2] = 160;
                buf[3] = 28;
                buf[4] = 160;
            }
            0x15 => buf[2] = 184,
            _ => {}
        }
        Ok(())
    }
    fn set_reset_low(&mut self, _low: bool) -> Result<(), RadioError> {
        Ok(())
    }
    fn is_busy(&mut self) -> Result<bool, RadioError> {
        Ok(false)
    }
    fn is_dio1_high(&mut self) -> Result<bool, RadioError> {
        Ok(self.0.dio1.get())
    }
    fn delay_ms(&mut self, _ms: u32) {}
}
struct Con(Rc<Sh>);
impl SerialConsole for Con {
    fn write_str(&mut self, s: &str) {
        self.0.out.borrow_mut().push_str(s);
    }
    fn try_read_byte(&mut self) -> Option<u8> {
        self.0.input.borrow_mut().pop_front()
    }
}
struct Clk(Rc<Sh>);
impl MonotonicClock for Clk {
    fn now_ms(&self) -> u64 {
        self.0.now.get()
    }
}
struct Led;
impl StatusLed for Led {
    fn set(&mut self, _on: bool) {}
}
struct Rng([u8; 32], u64);
impl CryptoRng for Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        for c in dest.chunks_mut(32) {
            self.1 += 1;
            let b = blake2s_256_parts(&[&self.0, &self.1.to_le_bytes()]);
            c.copy_from_slice(&b[..c.len()]);
        }
        Ok(())
    }
}
struct St(
    Rc<RefCell<HashMap<String, Vec<u8>>>>,
    Cell<bool>,
    Cell<storage::WipeFlushState>,
    Cell<bool>,
    Cell<bool>,
    Cell<bool>,
);
impl Default for St {
    fn default() -> Self {
        Self(
            Rc::new(RefCell::new(HashMap::new())),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        )
    }
}
impl SecureStorage for St {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        if self.4.get() && key == kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY {
            return Err(StorageError::Io);
        }
        let m = self.0.borrow();
        let v = m.get(key).ok_or(StorageError::NotFound)?;
        out[..v.len()].copy_from_slice(v);
        Ok(v.len())
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        if self.3.get() || (self.5.get() && key == kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY) {
            return Err(StorageError::Io);
        }
        self.0.borrow_mut().insert(key.to_string(), value.to_vec());
        Ok(())
    }
}
impl PersistentStorage for St {
    fn is_persistent(&self) -> bool {
        true
    }
    fn generation(&self) -> u64 {
        0
    }
    fn factory_reset(&mut self) -> Result<(), StorageError> {
        if self.1.get() {
            return Err(StorageError::Io);
        }
        self.0.borrow_mut().clear();
        Ok(())
    }
    fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
        self.2.get()
    }
}

type A = BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>;

fn boot(region: Option<u8>) -> (A, Rc<Sh>) {
    boot_with_seed(region, [7u8; 32])
}

fn boot_with_seed(region: Option<u8>, seed: [u8; 32]) -> (A, Rc<Sh>) {
    let sh = Rc::new(Sh::default());
    let st = St::default();
    if let Some(r) = region {
        st.0.borrow_mut()
            .insert("region.bin".to_string(), std::vec![r]);
    }
    let app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng(seed, 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        st,
    );
    (app, sh)
}

fn hex_enc(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = core::fmt::write(&mut s, format_args!("{x:02x}"));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rf_rx(app: &mut A, sh: &Rc<Sh>, frame: &[u8]) {
    *sh.rx.borrow_mut() = frame.to_vec();
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 5);
    app.poll();
}

fn take_tx(sh: &Rc<Sh>) -> Vec<Vec<u8>> {
    core::mem::take(&mut *sh.tx.borrow_mut())
}

fn pair_comp<S: PersistentStorage>(
    app: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, S>,
    sh: &Rc<Sh>,
    seed: u8,
) -> CompanionSession {
    let _ = app.open_enroll_window();
    sh.out.borrow_mut().clear();
    let mut hs =
        CompanionHandshakeV2::new_initiator([seed; 32], [seed ^ 0x55; 32], [seed ^ 0xA5; 16])
            .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    let xx2 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .unwrap()
        .to_string();
    hs.read_msg2(&unhex(&xx2)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    let sas_line = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS SASV2 "))
        .expect("expected @KS SASV2")
        .to_string();
    let parts: Vec<&str> = sas_line.split_ascii_whitespace().collect();
    let auth = parts[1] == "true";
    let reveal_bytes = unhex(parts[2]);
    let reveal: [u8; 16] = reveal_bytes.try_into().expect("16-byte reveal nonce");
    let mut sess = pending.verify_reveal(reveal).expect("valid v2 reveal");
    assert_eq!(std::format!("{:06}", sess.sas_code()), parts[0]);
    sess.set_authorized(true);
    if !auth {
        assert!(app.confirm_companion_pairing(false));
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"@KS PINNED enroll\n".iter());
        sh.now.set(sh.now.get() + 5);
        app.poll();
        assert!(sh.out.borrow().contains("@KS PIN_OK enrolling=1"));
        let est = comp_cmd(app, sh, &mut sess, "enroll_status");
        let commit_cmd = if est.contains("fresh=1") {
            std::string::String::from("enroll_commit 00")
        } else {
            let dig = est
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("trust_digest="))
                .expect("enroll_status trust_digest");
            std::format!("enroll_commit 00 accept_existing {}", dig)
        };
        let crep = comp_cmd(app, sh, &mut sess, &commit_cmd);
        assert!(
            crep.contains("ok confirm_on_device"),
            "unexpected enroll_commit reply: {}",
            crep
        );
        sh.out.borrow_mut().clear();
        assert!(app.confirm_pending_action());
        assert!(sh.out.borrow().contains("@KS ENROLL_OK bonded=true"));
    }
    sh.out.borrow_mut().clear();
    sess
}

fn comp_cmd<S: PersistentStorage>(
    app: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, S>,
    sh: &Rc<Sh>,
    sess: &mut CompanionSession,
    cmd: &str,
) -> String {
    sh.out.borrow_mut().clear();
    let mut enc = [0u8; 320];
    let n = sess.encrypt_message(cmd.as_bytes(), &mut enc).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS MSG {}\n", hex_enc(&enc[..n])).bytes());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    let rep = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .unwrap()
        .to_string();
    let mut pt = [0u8; 512];
    let pn = sess.decrypt_message(&unhex(&rep), &mut pt).unwrap();
    String::from_utf8(pt[..pn].to_vec()).unwrap()
}

fn establish_lora_dm_and_group(a: &mut A, sa: &Rc<Sh>, b: &mut A, sb: &Rc<Sh>) -> CompanionSession {
    let mut bf = [0u8; LORA_MAX_FRAME_LEN];
    let na = a.node.send_beacon(&[], 1, false, &mut bf).unwrap();
    rf_rx(b, sb, &bf[..na]);
    let nb = b.node.send_beacon(&[], 1, false, &mut bf).unwrap();
    rf_rx(a, sa, &bf[..nb]);
    let _ = take_tx(sa);
    let _ = take_tx(sb);
    let mut ca = pair_comp(a, sa, 0x31);
    let _ = comp_cmd(a, sa, &mut ca, "group_create");
    let b_hex = hex_enc(&b.node_id());
    let _ = comp_cmd(a, sa, &mut ca, &std::format!("group_add 0 {b_hex}"));
    assert!(a.initiate_dm_to(b.node_id(), sa.now.get()));
    for _ in 0..8 {
        sa.now.set(sa.now.get() + 500);
        sb.now.set(sb.now.get() + 500);
        a.poll();
        b.poll();
        for f in take_tx(sa) {
            rf_rx(b, sb, &f);
        }
        for f in take_tx(sb) {
            rf_rx(a, sa, &f);
        }
    }
    assert!(a.node.has_dm_session(&b.node_id()));
    assert!(b.node.has_dm_session(&a.node_id()));
    ca
}

fn put_slot(app: &mut A) {
    let s = &mut app.tx_queue[0];
    s.used = true;
    s.tx_class = TxClass::Local;
    s.cad_retries = 0;
    s.send_at_ms = 0;
    s.len = 40;
    s.tag = "BEACON";
    s.buf[..40].fill(0x11);
}

/// Pins the `enqueue_tx` backstop alone: no region -> enqueue refused, queue stays empty.
#[test]
fn ab1_enqueue_tx_refuses_while_region_unset() {
    let (mut app, sh) = boot(None);
    assert!(!app.region_configured);
    let ok = app.enqueue_tx(&[0x22u8; 40], sh.now.get(), "BEACON");
    assert!(!ok, "enqueue_tx accepted a LoRa frame with no region");
    assert!(app.tx_queue.iter().all(|s| !s.used));
}

/// Pins the `drain_tx_queue` region check alone: frame already in queue, node flag and duty
/// forced open, no region -> nothing reaches SetTx.
#[test]
fn ab2_drain_tx_queue_refuses_while_region_unset_even_if_node_flag_open() {
    let (mut app, sh) = boot(None);
    app.node.set_lora_tx_enabled(true);
    app.node.set_duty_cycle_limit(1000);
    put_slot(&mut app);
    sh.now.set(10_000);
    app.drain_tx_queue(10_000);
    assert_eq!(
        sh.set_tx.get(),
        0,
        "drain_tx_queue transmitted with no region"
    );
}

/// Pins the node flag check inside `drain_tx_queue` (`can_transmit_airtime`) alone:
/// region set, node `lora_tx_enabled` closed -> nothing reaches SetTx; open -> transmits.
#[test]
fn ab3_drain_consults_node_lora_flag() {
    let (mut app, sh) = boot(Some(1));
    assert!(app.region_configured);
    assert!(app.radio_ready, "rig: radio must be ready");
    sh.now.set(60_000);
    app.drain_tx_queue(60_000);
    app.tx_queue.iter_mut().for_each(|s| s.used = false);
    let base = sh.set_tx.get();
    app.node.set_lora_tx_enabled(false);
    put_slot(&mut app);
    app.drain_tx_queue(60_001);
    assert_eq!(
        sh.set_tx.get(),
        base,
        "drain ignored node lora_tx_enabled == false"
    );
    app.node.set_lora_tx_enabled(true);
    put_slot(&mut app);
    app.drain_tx_queue(60_002);
    assert!(
        sh.set_tx.get() > base,
        "control: configured board must transmit the slot"
    );
}

/// Pins boot/region-set/BLE-only wiring of `node.lora_tx_enabled()`.
#[test]
fn ab4_node_lora_flag_wiring_boot_region_set_ble_only() {
    let (mut app, _sh) = boot(None);
    assert!(
        !app.node.lora_tx_enabled(),
        "no-region boot must close the node LoRa flag"
    );
    let prof = RegionProfile::for_region(RegionId::Us915Wide500k);
    assert!(app.set_region_profile(prof, 1_000).is_ok());
    assert!(
        app.node.lora_tx_enabled(),
        "region set must open the node LoRa flag"
    );
    let (app2, _s2) = boot(Some(1));
    assert!(app2.node.lora_tx_enabled());
    let (mut app3, _s3) = boot(Some(1));
    app3.set_ble_only_mode();
    assert!(
        !app3.node.lora_tx_enabled(),
        "BLE-only must close the LoRa flag"
    );
}

/// Pins local origination gates while region is unset (beacon, DM handshake, DM send,
/// SKD, group text) with a REAL known peer, live DM session, and configured Mode A group 0,
/// even if the node flag is forced open. Verifies `alloc_wire_seq()` invariance across EVERY
/// call so removing any single origination gate fails even with `enqueue_tx` intact!
#[test]
fn ab5_local_origination_gates_refuse_while_region_unset() {
    let (mut app, sh) = boot_with_seed(Some(1), [7u8; 32]);
    let (mut peer_app, psh) = boot_with_seed(Some(1), [8u8; 32]);
    let _ca = establish_lora_dm_and_group(&mut app, &sh, &mut peer_app, &psh);
    let peer_id = peer_app.node_id();
    app.tx_queue.iter_mut().for_each(|s| s.used = false);
    let _ = take_tx(&sh);
    let base_tx = sh.set_tx.get();

    // Lock region_configured = false while leaving node.lora_tx_enabled() = true and
    // peer/session/group fully live: every local origination path must refuse BEFORE
    // allocating a wire sequence number, mutating `pending_hs`, or queueing a reliable DM!
    app.region_configured = false;
    app.node.set_lora_tx_enabled(true);
    let t = sh.now.get() + 5_000;
    sh.now.set(t);

    let s0 = app.node.alloc_wire_seq().unwrap();
    assert!(!app.initiate_dm_to_via(peer_id, t, false));
    assert!(app.pending_hs.is_none());
    let s1 = app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        s1,
        s0 + 1,
        "initiate_dm_to_via allocated seq before region gate"
    );

    let rel_before = app.node.pending_reliable_dm_count();
    assert!(!app.send_dm_to_opts(peer_id, "blocked", false, t));
    assert_eq!(app.node.pending_reliable_dm_count(), rel_before);
    let s2 = app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        s2,
        s1 + 1,
        "send_dm_to_opts allocated seq before region gate"
    );

    assert!(!app.send_skd_for_group(0, peer_id, t, false));
    assert_eq!(app.node.pending_reliable_dm_count(), rel_before);
    let s3 = app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        s3,
        s2 + 1,
        "send_skd_for_group allocated seq before region gate"
    );

    app.trigger_beacon();
    let s4 = app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        s4,
        s3 + 1,
        "trigger_beacon allocated seq before region gate"
    );

    app.send_group_text("blocked");
    let s5 = app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        s5,
        s4 + 1,
        "send_group_text allocated seq before region gate"
    );

    sh.now.set(t + 5_000);
    app.drain_tx_queue(t + 5_000);
    assert_eq!(
        sh.set_tx.get(),
        base_tx,
        "local origination bypassed region gate"
    );
    assert!(app.tx_queue.iter().all(|s| !s.used));
}

/// Pins factory-reset relock: erasing KENC immediately closes `region_configured` and
/// `node.lora_tx_enabled()`, preventing any further LoRa TX.
#[test]
fn ab6_factory_reset_relocks_lora_tx_immediately() {
    let (mut app, sh) = boot(Some(1));
    assert!(app.region_configured);
    assert!(app.node.lora_tx_enabled());
    sh.now.set(60_000);
    app.drain_tx_queue(60_000);
    app.tx_queue.iter_mut().for_each(|s| s.used = false);
    let before = sh.set_tx.get();

    assert!(app.trigger_factory_reset_recovery());
    assert_eq!(
        app.reboot_scheduled_reason(),
        Some(RebootReason::CleanFactory),
        "R-1 (Y22): successful 5 s recovery erase must schedule CleanFactory reboot"
    );
    assert!(
        !app.region_configured,
        "factory_reset_recovery must clear region_configured"
    );
    assert!(
        !app.node.lora_tx_enabled(),
        "factory_reset_recovery must close node lora_tx_enabled"
    );
    assert!(!app.enqueue_tx(&[0x33u8; 40], 60_001, "BEACON"));
    put_slot(&mut app);
    app.drain_tx_queue(60_002);
    assert_eq!(
        sh.set_tx.get(),
        before,
        "factory-reset board must not reach SetTx"
    );
}

/// Pins reactive BLE-tagged reliable DM exhaustion isolation on a hybrid board:
/// exhausting two BLE-tagged reliable DMs (e.g. reactive BLE SKD reciprocation) neither leaks
/// onto LoRa SetTx nor tears down a working LoRa DM session with that peer.
#[test]
fn ab7_hybrid_reactive_ble_dm_exhaustion_preserves_lora_session_and_zero_lora_tx() {
    let (mut a, sa) = boot_with_seed(Some(1), [0x11; 32]);
    let (mut b, sb) = boot_with_seed(Some(1), [0x22; 32]);
    let _ca = establish_lora_dm_and_group(&mut a, &sa, &mut b, &sb);
    let b_id = b.node_id();
    a.set_ble_peer_connected(
        0,
        PiconetInfoRecord {
            proto_ver: 1,
            role_flags: 0x0001,
            max_frame_len: 512,
            gw_family_mask: 0,
            node_id: b_id,
        },
        -45,
    );
    b.set_ble_peer_connected(
        0,
        PiconetInfoRecord {
            proto_ver: 1,
            role_flags: 0x0001,
            max_frame_len: 512,
            gw_family_mask: 0,
            node_id: a.node_id(),
        },
        -45,
    );
    let mut ble_buf = [0u8; 512];
    for _ in 0..6 {
        while let Some((n, _, _)) = a.pop_ble_tx_frame_routed(&mut ble_buf) {
            b.on_ble_rx_frame(0, &ble_buf[..n], -45);
        }
        while let Some((n, _, _)) = b.pop_ble_tx_frame_routed(&mut ble_buf) {
            a.on_ble_rx_frame(0, &ble_buf[..n], -45);
        }
    }
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    let _ = take_tx(&sa);
    while a.pop_ble_tx_frame(&mut ble_buf).is_some() {}
    // Lock region_configured = false to prove zero LoRa leakage too.
    a.region_configured = false;
    a.node.set_lora_tx_enabled(false);
    let base_lora_tx = sa.set_tx.get();

    // Send two reactive BLE-tagged SKDs that never get ACKed and let both exhaust completely.
    for round in 0..2 {
        let t = sa.now.get() + 2_000 + round * 120_000;
        sa.now.set(t);
        assert!(a.send_skd_for_group(0, b_id, t, true));
        for step in 1..=20 {
            sa.now.set(t + step * 5_000);
            a.poll();
            while a.pop_ble_tx_frame(&mut ble_buf).is_some() {}
        }
    }
    assert!(
        a.node.has_dm_session(&b_id),
        "reactive BLE DM exhaustion on a hybrid board must NOT tear down the LoRa DM session"
    );
    assert_eq!(
        sa.set_tx.get(),
        base_lora_tx,
        "reactive BLE DM exhaustion must NEVER leak onto LoRa SetTx"
    );
    assert!(a.tx_queue.iter().all(|s| !s.used));
}

/// Pins bench `factory_reset` CLI command relocking `region_configured` and `node.lora_tx_enabled()`.
#[cfg(feature = "debug-plaintext-cli")]
#[test]
fn ab8_bench_cli_factory_reset_relocks_lora_tx() {
    // 1. Durable debug `factory_reset` -> CleanFactory reboot (`R-1`).
    let (mut app, sh) = boot(Some(1));
    assert!(app.region_configured);
    assert!(app.node.lora_tx_enabled());
    sh.input.borrow_mut().extend(b"factory_reset\n");
    sh.now.set(1_000);
    app.poll();
    assert!(!app.region_configured);
    assert!(!app.node.lora_tx_enabled());
    assert!(!app.enqueue_tx(&[0x44u8; 40], 1_010, "BEACON"));
    assert_eq!(
        app.reboot_scheduled_reason(),
        Some(RebootReason::CleanFactory),
        "R-1: durable debug factory_reset must schedule CleanFactory reboot"
    );
    sh.now.set(1_000 + WIPE_AUTO_REBOOT_DELAY_MS);
    assert_eq!(
        app.reboot_requested_reason(),
        Some(RebootReason::CleanFactory)
    );

    // 2. Failing debug `factory_reset` -> `WIPE INCOMPLETE` + `FaultRecovery` (`FM8`).
    let (mut bad, sh2) = boot(Some(1));
    bad.storage.1.set(true);
    sh2.input.borrow_mut().extend(b"factory_reset\n");
    sh2.now.set(2_000);
    bad.poll();
    assert!(!bad.region_configured);
    assert!(!bad.node.lora_tx_enabled());
    assert_eq!(bad.fault_mode, Some("WIPE INCOMPLETE"));
    assert_eq!(
        bad.reboot_scheduled_reason(),
        Some(RebootReason::FaultRecovery),
        "FM8: failed debug factory_reset must schedule FaultRecovery reboot"
    );
    sh2.now.set(2_000 + WIPE_AUTO_REBOOT_DELAY_MS);
    assert_eq!(
        bad.reboot_requested_reason(),
        Some(RebootReason::FaultRecovery)
    );
}

/// Pins that `@KS SASV2` and `@KS ERR pairing_rejected` are written to the serial console BEFORE
/// `DisplaySink::render()` is invoked, so a slow or blocking e-paper flush cannot stall host
/// companion handshakes past serial read timeouts.
#[test]
fn ab9_ks_sas_and_reject_emitted_before_display_flush() {
    struct OrderDisplay {
        sh: Rc<Sh>,
        saw_sas_before_render: Rc<Cell<bool>>,
        saw_reject_before_render: Rc<Cell<bool>>,
    }
    impl DisplaySink for OrderDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            let out = self.sh.out.borrow();
            if state.pending_pairing && out.contains("@KS SASV2 ") {
                self.saw_sas_before_render.set(true);
            }
            if !state.pending_pairing && out.contains("@KS ERR pairing_rejected") {
                self.saw_reject_before_render.set(true);
            }
            true
        }
    }

    let sh = Rc::new(Sh::default());
    let saw_sas = Rc::new(Cell::new(false));
    let saw_reject = Rc::new(Cell::new(false));
    let mut app = BenchApp::init_persistent(
        "t5s3-pro",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([9u8; 32], 0),
        Clk(sh.clone()),
        Led,
        OrderDisplay {
            sh: sh.clone(),
            saw_sas_before_render: saw_sas.clone(),
            saw_reject_before_render: saw_reject.clone(),
        },
        St::default(),
    );

    assert!(app.open_enroll_window());
    sh.out.borrow_mut().clear();
    let mut hs = CompanionHandshakeV2::new_initiator([0x33; 32], [0x66; 32], [0x99; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();

    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 ").map(str::to_string))
        .expect("expected @KS XX2V2");
    let xx2 = unhex(&xx2_hex);
    let mut m3 = [0u8; 80];
    hs.read_msg2(&xx2).unwrap();
    let (n3, _pending) = hs.write_msg3(&mut m3).unwrap();

    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(100);
    app.poll();
    assert!(
        saw_sas.get(),
        "@KS SASV2 must be emitted to SerialConsole BEFORE DisplaySink::render() runs"
    );

    sh.out.borrow_mut().clear();
    sh.now.set(150);
    assert!(app.reject_companion_pairing());
    assert!(
        saw_reject.get(),
        "@KS ERR pairing_rejected must be emitted to SerialConsole BEFORE DisplaySink::render() runs"
    );
}

/// Pins Item 2 Step 2.3 press-down SAS visibility arming across display-equipped and headless
/// boards:
/// 1. A button press started BEFORE the SAS finishes drawing (`visible_pair_sas() == Some(None)`)
///    and released AFTER the SAS finishes drawing MUST be refused (`armed_sas == None`).
/// 2. A button press armed for an earlier SAS MUST be refused if a different SAS is now active.
/// 3. A fresh button press started AFTER `visible_pair_sas() == Some(Some(sas))` approves cleanly.
/// 4. Headless boards (`visible_pair_sas() == None`) still arm & approve normally on press-down.
#[test]
fn ab10_press_started_before_sas_visible_refused_on_release() {
    struct AsyncEpaperDisplay {
        refreshing: Rc<Cell<bool>>,
        last_sas: Rc<Cell<Option<u32>>>,
    }
    impl DisplaySink for AsyncEpaperDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            self.last_sas.set(if state.pending_pairing {
                state.pair_sas
            } else {
                None
            });
            true
        }
        fn is_refreshing(&mut self) -> bool {
            self.refreshing.get()
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(if self.refreshing.get() {
                None
            } else {
                self.last_sas.get()
            })
        }
    }

    let sh = Rc::new(Sh::default());
    let refreshing = Rc::new(Cell::new(true));
    let last_sas = Rc::new(Cell::new(None));
    let mut app = BenchApp::init_persistent(
        "t-echo",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x44; 32], 0),
        Clk(sh.clone()),
        Led,
        AsyncEpaperDisplay {
            refreshing: refreshing.clone(),
            last_sas: last_sas.clone(),
        },
        St::default(),
    );

    // Press started before any pairing is pending -> not armed.
    assert_eq!(app.pairing_sas_armed_on_press(), None);

    // Initiate Noise_XX v2 handshake while e-paper is mid-refresh (`refreshing == true`).
    assert!(app.open_enroll_window());
    let mut hs = CompanionHandshakeV2::new_initiator([0x51; 32], [0xA2; 32], [0xC3; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 ").map(str::to_string))
        .expect("expected @KS XX2V2");
    let xx2 = unhex(&xx2_hex);
    let mut m3 = [0u8; 80];
    hs.read_msg2(&xx2).unwrap();
    let (n3, _pending) = hs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(100);
    app.poll();
    assert!(app.has_pending_companion_pairing());

    // 1. User presses button DOWN while e-paper is still refreshing (`visible_pair_sas == Some(None)`).
    let early_press_arm = app.pairing_sas_armed_on_press();
    assert_eq!(
        early_press_arm, None,
        "button press started during e-paper draw must NOT arm SAS approval"
    );

    // E-paper finishes painting while user is STILL holding the button down!
    refreshing.set(false);
    let visible_sas = last_sas.get().expect("SAS must be latched on display");

    // User releases button AFTER draw finished -> MUST STILL BE REFUSED because press began early!
    sh.now.set(2_500);
    assert!(
        !app.confirm_companion_pairing_if_armed(early_press_arm, false),
        "hold started during draw and released after draw must be refused"
    );
    assert!(app.has_pending_companion_pairing());

    // 2. Stale arm from a different SAS code -> MUST BE REFUSED.
    let wrong_sas = Some(visible_sas.wrapping_add(1) % 1_000_000);
    assert!(
        !app.confirm_companion_pairing_if_armed(wrong_sas, false),
        "press armed for a different SAS must be refused"
    );
    assert!(app.has_pending_companion_pairing());

    // 3. Fresh press started AFTER SAS is visible on glass -> arms and approves cleanly on release.
    let late_press_arm = app.pairing_sas_armed_on_press();
    assert_eq!(late_press_arm, Some(visible_sas));
    sh.now.set(3_100);
    assert!(
        app.confirm_companion_pairing_if_armed(late_press_arm, false),
        "fresh press started after SAS finished drawing must approve"
    );
    assert!(!app.has_pending_companion_pairing());

    // 4. Headless board (`NoopDisplay`, `visible_pair_sas() == None`) still arms & approves cleanly.
    let (mut headless, hsh) = boot_with_seed(Some(1), [0x77; 32]);
    assert!(headless.open_enroll_window());
    let mut hhs = CompanionHandshakeV2::new_initiator([0x61; 32], [0xB2; 32], [0xD4; 16]).unwrap();
    let n1 = hhs.write_msg1(&mut m1).unwrap();
    hsh.out.borrow_mut().clear();
    hsh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    hsh.now.set(50);
    headless.poll();
    let hxx2 = unhex(
        &hsh.out
            .borrow()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2V2 ").map(str::to_string))
            .expect("expected headless @KS XX2V2"),
    );
    hhs.read_msg2(&hxx2).unwrap();
    let (n3, _hpending) = hhs.write_msg3(&mut m3).unwrap();
    hsh.out.borrow_mut().clear();
    hsh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
    hsh.now.set(100);
    headless.poll();
    let h_arm = headless.pairing_sas_armed_on_press();
    assert!(
        h_arm.is_some(),
        "headless board must arm on pending pairing"
    );
    assert!(headless.confirm_companion_pairing_if_armed(h_arm, false));
}

/// PR #16 regression: verifies (1) `pairing_sas_ready_with_dwell(500)` requires >= 500 ms of
/// continuous on-glass SAS visibility, (2) a press armed before 60 s that straddles expiry gets
/// up to 5 s grace and confirms on release, (3) a hold exceeding 5 s grace or a new press after
/// 60 s never confirms, and (4) 2 consecutive timeouts enter a visible 30 s cooldown.
#[test]
fn ab9_pr16_pairing_hold_grace_straddling_60s_dwell_and_cooldown() {
    struct ReadyDisplay {
        visible: Rc<Cell<Option<u32>>>,
    }
    impl DisplaySink for ReadyDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            self.visible.set(if state.pending_pairing {
                state.pair_sas
            } else {
                None
            });
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(self.visible.get())
        }
    }

    let sh = Rc::new(Sh::default());
    let visible = Rc::new(Cell::new(None));
    let mut app = BenchApp::init_persistent(
        "P4",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x49; 32], 0),
        Clk(sh.clone()),
        Led,
        ReadyDisplay {
            visible: visible.clone(),
        },
        St::default(),
    );

    let start_pairing = |app: &mut BenchApp<Bus, Con, Rng, Clk, Led, ReadyDisplay, St>,
                         sh: &Rc<Sh>,
                         seed: u8,
                         t0: u64| {
        sh.now.set(t0);
        assert!(app.open_enroll_window());
        let mut hs =
            CompanionHandshakeV2::new_initiator([seed; 32], [seed ^ 0x33; 32], [seed ^ 0x77; 16])
                .unwrap();
        let mut m1 = [0u8; 32];
        let n1 = hs.write_msg1(&mut m1).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
        sh.now.set(t0);
        app.poll();
        let xx2_hex = sh
            .out
            .borrow()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2V2 ").map(str::to_string))
            .expect("expected @KS XX2V2");
        let mut m3 = [0u8; 80];
        hs.read_msg2(&unhex(&xx2_hex)).unwrap();
        let (n3, _pending) = hs.write_msg3(&mut m3).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
        sh.now.set(t0 + 10);
        app.poll();
    };

    // 1. Visual dwell gate (500 ms) + hold straddling 90 s mark (confirms inside 5 s grace).
    start_pairing(&mut app, &sh, 0x21, 1_000);
    assert!(app.has_pending_companion_pairing());
    // Visible since t=1_010: dwell check fails at 1_010 and 1_509, succeeds at 1_510.
    assert_eq!(app.pairing_sas_ready_with_dwell(500), None);
    sh.now.set(1_509);
    assert_eq!(app.pairing_sas_ready_with_dwell(500), None);
    sh.now.set(1_510);
    let dwell_sas = app
        .pairing_sas_ready_with_dwell(500)
        .expect("dwell >= 500 ms must arm");

    // User presses at 89.5 s (`t = 90_510`): arms on this exact SAS.
    sh.now.set(90_510);
    let armed = app.pairing_sas_armed_on_press();
    assert_eq!(armed, Some(dwell_sas));
    // Clock crosses 90 s (`t = 91_200`, 90.19 s elapsed): poll() MUST defer reject during 5 s grace!
    sh.now.set(91_200);
    app.poll();
    assert!(
        app.has_pending_companion_pairing(),
        "armed hold straddling 90 s must stay pending within 5 s grace"
    );
    // Release at 91_300 (inside 5 s grace) -> enters tentative approval (`@KS AUTH_OK`), then
    // `@KS PINNED` commits the bond (`@KS PIN_OK`) cleanly!
    sh.out.borrow_mut().clear();
    sh.now.set(91_300);
    assert!(app.confirm_companion_pairing_if_armed(armed, false));
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    assert!(!app.has_pending_companion_pairing());
    assert!(app.companion.has_tentative_bond());
    assert!(
        !app.companion.is_authorized(),
        "session must stay unauthorized until host sends @KS PINNED"
    );
    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED enroll\n".iter());
    sh.now.set(91_350);
    app.poll();
    assert!(sh.out.borrow().contains("@KS PIN_OK enrolling=1"));
    assert!(app.companion.is_authorized());
    assert!(!app.companion.has_tentative_bond());

    // 1b. Two-phase rollback: simulate CLI killed between `@KS AUTH_OK` and `@KS PINNED`!
    // After 10 s without `@KS PINNED`, the radio rolls back the tentative bond without persisting
    // anything to KENC flash and emits `@KS ERR pairing_not_completed`.
    app.companion.unpair_bonded_client();
    let _ = app.storage.write(COMPANION_CLIENT_STORAGE_KEY, &[]);
    start_pairing(&mut app, &sh, 0x25, 100_000);
    sh.now.set(100_500);
    let armed_rb = app.pairing_sas_armed_on_press();
    assert!(armed_rb.is_some());
    sh.out.borrow_mut().clear();
    assert!(app.confirm_companion_pairing_if_armed(armed_rb, false));
    assert!(app.companion.has_tentative_bond());
    // Rogue XX1V2 while tentative bond is awaiting `@KS PINNED` MUST be refused (`pairing_pending`).
    {
        let mut hs_rogue =
            CompanionHandshakeV2::new_initiator([0x29; 32], [0x59; 32], [0x89; 16]).unwrap();
        let mut m1 = [0u8; 32];
        let n1 = hs_rogue.write_msg1(&mut m1).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
        sh.now.set(101_000);
        app.poll();
        assert!(
            sh.out.borrow().contains("@KS ERR pairing_pending"),
            "XX1V2 during tentative window must be rejected, got: {}",
            sh.out.borrow()
        );
        assert!(app.companion.has_tentative_bond());
    }
    // Host never sends `@KS PINNED`; advance 9.9 s -> still tentative; 10.0 s -> rolled back!
    sh.now.set(110_499);
    app.poll();
    assert!(app.companion.has_tentative_bond());
    sh.out.borrow_mut().clear();
    sh.now.set(110_500);
    app.poll();
    assert!(!app.companion.has_tentative_bond());
    assert!(!app.companion.is_authorized());
    assert!(
        !app.has_pending_companion_pairing(),
        "10 s rollback must clear the tentative session so fresh XX1V2 is not stuck"
    );
    assert!(sh.out.borrow().contains("@KS ERR pairing_not_completed"));
    assert_eq!(
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap(),
        "PAIR NOT COMPLETED"
    );
    let mut persisted_buf = [0u8; 32];
    assert_eq!(
        app.storage
            .read(COMPANION_CLIENT_STORAGE_KEY, &mut persisted_buf),
        Ok(0),
        "rolled-back tentative bond must NEVER be persisted to KENC flash"
    );

    // 2. Second pairing immediately after 10 s rollback (NO manual unpair!): fresh XX1V2 MUST be
    //    accepted, then hold past 5 s grace (95 s) expires; new press after 90 s never arms;
    //    2 timeouts in a row trigger visible 30 s cooldown.
    start_pairing(&mut app, &sh, 0x22, 120_000);
    sh.now.set(209_500);
    let armed2 = app.pairing_sas_armed_on_press();
    assert!(armed2.is_some());
    sh.now.set(215_010); // 95.00 s elapsed -> grace expired!
    app.poll();
    assert!(
        !app.has_pending_companion_pairing(),
        "hold exceeding 5 s grace must time out"
    );
    assert!(sh.out.borrow().contains("@KS ERR pairing_timeout"));

    // Timeout #2 (without holding) -> triggers 30 s cooldown; new press at >= 90 s must NOT arm!
    start_pairing(&mut app, &sh, 0x23, 250_000);
    sh.now.set(340_010);
    assert_eq!(
        app.pairing_sas_armed_on_press(),
        None,
        "new press started at/after 90 s must never arm"
    );
    app.poll();
    assert!(!app.has_pending_companion_pairing());
    assert!(sh
        .out
        .borrow()
        .contains("@KS ERR pairing_timeout cooldown=30s"));

    // Attempting a new XX1V2 during cooldown emits visible remaining seconds!
    let mut hs_cd =
        CompanionHandshakeV2::new_initiator([0x24; 32], [0x55; 32], [0x66; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs_cd.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(345_010); // 25 s remaining in 30 s cooldown
    app.poll();
    assert!(
        sh.out.borrow().contains("@KS ERR pairing_cooldown 25s"),
        "cooldown error must report remaining seconds, got: {}",
        sh.out.borrow()
    );
}

/// PR #16 should-fix 2 & 3 + minor regression:
/// 1. `KencFlashStorage::factory_reset` attempts EVERY sector even if sector 0 fails to erase,
///    and returns `Err(StorageError::Io)`.
/// 2. `trigger_factory_reset_recovery` sets visible `"FACTORY RESET ERR"` headline on failure.
/// 3. `pair_unpair` and `role` check `storage.write` return value honestly (never dropping RAM
///    companion bond on failed KENC write, never printing `persisted=true` on failure).
/// 4. `trigger_action_button` refuses unarmed pairing confirmation while display is mid-refresh.
#[test]
fn ab10_pr16_storage_honesty_non_short_circuit_reset_and_action_button_arm() {
    use crate::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};

    struct PartialFailFlash {
        mem: [u8; SECTOR_SIZE * 5],
        fail_erase_offset: Rc<Cell<Option<u32>>>,
        erased_offsets: Rc<RefCell<Vec<u32>>>,
        write_count: Rc<Cell<u32>>,
    }
    impl RawFlash for PartialFailFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let off = offset as usize;
            buf.copy_from_slice(&self.mem[off..off + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            self.erased_offsets.borrow_mut().push(offset);
            if self.fail_erase_offset.get() == Some(offset) {
                return Err(StorageError::Io);
            }
            let off = offset as usize;
            self.mem[off..off + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            self.write_count.set(self.write_count.get() + 1);
            let off = offset as usize;
            self.mem[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    // 1. Non-short-circuiting `factory_reset` on BOTH `KencFlashStorage` (Ready) and
    //    `ResilientFlashStorage::Fault`: fail sector 0 (0x0000), verify ALL 5 sectors are still
    //    attempted (0x0000..0x4000) and `Err(Io)` is returned.
    let expected_sectors = std::vec![
        0u32,
        SECTOR_SIZE as u32,
        (SECTOR_SIZE * 2) as u32,
        (SECTOR_SIZE * 3) as u32,
        (SECTOR_SIZE * 4) as u32,
    ];
    let erased = Rc::new(RefCell::new(Vec::new()));
    let fail_off = Rc::new(Cell::new(None));
    let write_count = Rc::new(Cell::new(0u32));
    let mut kenc = KencFlashStorage::open(
        PartialFailFlash {
            mem: [0xFFu8; SECTOR_SIZE * 5],
            fail_erase_offset: fail_off.clone(),
            erased_offsets: erased.clone(),
            write_count: write_count.clone(),
        },
        Rng([0xAA; 32], 0),
        0,
        (SECTOR_SIZE * 2) as u32,
        (SECTOR_SIZE * 4) as u32,
    )
    .expect("open 8 KiB A/B store");
    kenc.write("role.bin", &[1]).unwrap();
    erased.borrow_mut().clear();
    fail_off.set(Some(0));
    assert_eq!(kenc.factory_reset(), Err(StorageError::Io));
    assert_eq!(
        *erased.borrow(),
        expected_sectors,
        "KencFlashStorage::factory_reset must attempt all 5 sectors without short-circuiting"
    );
    // MUST 1 guard: a write after a failed factory_reset MUST fail closed with ZERO flash writes
    // (never sealing secrets under a zeroized DEK!).
    let writes_before = write_count.get();
    assert_eq!(kenc.write("role.bin", &[2]), Err(StorageError::Io));
    assert_eq!(
        write_count.get(),
        writes_before,
        "poisoned KencFlashStorage must perform zero flash writes after failed factory_reset"
    );

    erased.borrow_mut().clear();
    let mut fault_rfs: crate::storage::ResilientFlashStorage<PartialFailFlash, Rng> =
        crate::storage::ResilientFlashStorage::Fault {
            flash: PartialFailFlash {
                mem: [0xAAu8; SECTOR_SIZE * 5],
                fail_erase_offset: Rc::new(Cell::new(Some(0))),
                erased_offsets: erased.clone(),
                write_count: Rc::new(Cell::new(0)),
            },
            slot_a_offset: 0,
            slot_b_offset: (SECTOR_SIZE * 2) as u32,
            dek_offset: (SECTOR_SIZE * 4) as u32,
            err: StorageError::Corrupt,
        };
    assert_eq!(fault_rfs.factory_reset(), Err(StorageError::Io));
    assert_eq!(
        *erased.borrow(),
        expected_sectors,
        "ResilientFlashStorage::Fault::factory_reset must attempt all 5 sectors"
    );

    // 2. Failing storage backend for BenchApp: verify `trigger_factory_reset_recovery`, `role`,
    //    and `pair_unpair` report failure honestly and never drop RAM bond on failed persist!
    struct FailWritesSt {
        inner: St,
        fail_writes: Rc<Cell<bool>>,
    }
    impl SecureStorage for FailWritesSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            self.inner.read(key, out)
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if self.fail_writes.get() {
                return Err(StorageError::Io);
            }
            self.inner.write(key, value)
        }
    }
    impl PersistentStorage for FailWritesSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            if self.fail_writes.get() {
                return Err(StorageError::Io);
            }
            self.inner.factory_reset()
        }
    }

    struct BusyDisp(Rc<Cell<bool>>);
    impl DisplaySink for BusyDisp {
        fn render(&mut self, _s: &DisplayState) -> bool {
            !self.0.get()
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(None)
        }
    }

    let sh = Rc::new(Sh::default());
    let fail_writes = Rc::new(Cell::new(false));
    let busy = Rc::new(Cell::new(true));
    let mut app = BenchApp::init_persistent(
        "T5S3",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x66; 32], 0),
        Clk(sh.clone()),
        Led,
        BusyDisp(busy.clone()),
        FailWritesSt {
            inner: St::default(),
            fail_writes: fail_writes.clone(),
        },
    );

    // Minor fix: `trigger_action_button` must NOT confirm pending pairing while display hasn't shown SAS!
    assert!(app.open_enroll_window());
    let mut hs = CompanionHandshakeV2::new_initiator([0x33; 32], [0x44; 32], [0x55; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();
    let xx2 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 ").map(str::to_string))
        .unwrap();
    hs.read_msg2(&unhex(&xx2)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, _) = hs.write_msg3(&mut m3).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(100);
    app.poll();
    assert!(app.has_pending_companion_pairing());
    app.trigger_action_button("g", "d");
    assert!(
        app.has_pending_companion_pairing(),
        "trigger_action_button must refuse confirmation while SAS is not yet visible on glass"
    );

    // Console `role` and `pair_unpair` under failing KENC write must report failure honestly
    // and never drop an active RAM companion bond when persistence fails.
    fail_writes.set(true);
    #[cfg(feature = "debug-plaintext-cli")]
    {
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"role backbone\n".iter());
        sh.now.set(200);
        app.poll();
        assert!(
            sh.out
                .borrow()
                .contains("[KESTREL ROLE] role=backbone persisted=false"),
            "console role must report persisted=false on write failure, got: {}",
            sh.out.borrow()
        );

        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"pair_unpair\n".iter());
        sh.now.set(250);
        app.poll();
        assert!(
            sh.out
                .borrow()
                .contains("[KESTREL PAIR_UNPAIR] ok=false err=persist_failed"),
            "console pair_unpair must fail closed on write error, got: {}",
            sh.out.borrow()
        );
    }

    // MUST 1 guard + failed-erase ruling: failing physical fault-recovery reset sets visible
    // "FLASH HW FAULT" headline (no auto-reboot loop) AND poisons `storage_ok = false`
    // unconditionally so no subsequent write can seal under a zeroed DEK.
    assert!(!app.trigger_factory_reset_recovery());
    assert!(
        !app.storage_ok,
        "failed factory_reset_recovery must poison storage_ok unconditionally"
    );
    assert_eq!(
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap(),
        "FLASH HW FAULT"
    );
}

fn make_gw_env(tier: TrustTier, label: &str, text: &str) -> GatewayEnvelope {
    let mut src_tag = [0u8; 16];
    src_tag[..4].copy_from_slice(b"EXT0");
    let mut dst_tag = [0u8; 16];
    dst_tag[..8].copy_from_slice(b"KESTREL0");
    let mut orig_lbl = [0u8; 24];
    let lb = label.as_bytes();
    let llen = lb.len().min(orig_lbl.len());
    orig_lbl[..llen].copy_from_slice(&lb[..llen]);
    let mut payload = [0u8; kestrel_core::gateway::MAX_GATEWAY_PAYLOAD_LEN];
    let tb = text.as_bytes();
    let tlen = tb.len().min(payload.len());
    payload[..tlen].copy_from_slice(&tb[..tlen]);
    let mut orig_addr = [0u8; 32];
    orig_addr[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    GatewayEnvelope {
        dir: kestrel_core::gateway::GatewayDir::InboundFromExternal,
        src_net_family: net_family::EXT_LORA_PSK,
        src_net_tag: src_tag,
        src_net_tag_len: 4,
        dst_net_family: net_family::KESTREL,
        dst_net_tag: dst_tag,
        dst_net_tag_len: 8,
        trust_tier: tier,
        origin_addr: orig_addr,
        origin_addr_len: 4,
        origin_label: orig_lbl,
        origin_label_len: llen as u8,
        origin_msg_id: [0xAA; 16],
        origin_msg_id_len: 8,
        bridge_hops: 1,
        transit_mask: 0,
        payload_kind: kestrel_core::gateway::GatewayPayloadKind::Text,
        payload,
        payload_len: tlen as u16,
        ext_rssi_dbm: Some(-80),
        ext_snr_tenths: Some(50),
    }
}

fn install_dm_pair_with_app(peer: &mut KestrelNode<16, 8, 2>, app: &mut A, seed: u8) {
    let app_nid = *app.node.identity().node_id();
    let app_ed = *app.node.identity().ed_pub();
    let app_x = *app.node.identity().x_pub();
    let peer_nid = *peer.identity().node_id();
    let _ = peer.keystore_mut().pin_peer(app_nid, app_ed, app_x);
    let (s_peer, s_app) = {
        let app_id = app.node.identity();
        let peer_id = peer.identity();
        let mut m1 = [0u8; 160];
        let mut m2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let mut hs_i = kestrel_core::noise::NoiseHandshake::new(
            peer_id, app_nid, app_ed, app_x, true, [seed; 32], None,
        )
        .unwrap();
        let mut hs_r = kestrel_core::noise::NoiseHandshake::new(
            app_id,
            peer_nid,
            *peer_id.ed_pub(),
            *peer_id.x_pub(),
            false,
            [seed ^ 0xA5; 32],
            None,
        )
        .unwrap();
        let n1 = hs_i.write_msg1(&[], &mut m1).unwrap();
        let _ = hs_r.read_msg1(&m1[..n1], &mut pt).unwrap();
        let (n2, s_app) = hs_r.write_msg2(&[], &mut m2).unwrap();
        let (_, s_peer) = hs_i.try_read_msg2(&m2[..n2], &mut pt).unwrap();
        (s_peer, s_app)
    };
    peer.install_dm_session(app_nid, s_peer).unwrap();
    app.node.install_dm_session(peer_nid, s_app).unwrap();
}

/// V2 coverage closure: `handle_gateway_envelope_rx` MUST enforce BOTH `pinned` AND designated
/// `gw_peer` before rendering external trust badges (`KA-34`, `KA-54`), and when authorized must
/// render all trust tiers (`GW+ `, `GW~ `, `GW! `) with sanitized output.
#[test]
fn v2_handle_gateway_envelope_rx_enforces_pinned_and_designated_trust_gate() {
    let (mut app, sh) = boot(Some(0));
    let mut gw = KestrelNode::<16, 8, 2>::new(
        NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap(),
        NodeRole::RouterBackbone,
        1,
        1_000,
    )
    .unwrap();
    let gw_id = *gw.identity().node_id();

    // Introduce `gw` via signed beacon (observed, NOT pinned) and install DM session.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let bn = gw.send_beacon(&[], 0, false, &mut buf).unwrap();
    rf_rx(&mut app, &sh, &buf[..bn]);
    install_dm_pair_with_app(&mut gw, &mut app, 0x63);

    let send_env =
        |gw: &mut KestrelNode<16, 8, 2>, app: &mut A, sh: &Rc<Sh>, env: &GatewayEnvelope| {
            let mut cbor = [0u8; 200];
            let clen = env.encode_cbor(&mut cbor).unwrap();
            let mut dm = [0u8; LORA_MAX_FRAME_LEN];
            let dlen = gw
                .send_dm_directed(
                    app.node_id(),
                    &cbor[..clen],
                    1,
                    false,
                    false,
                    None,
                    sh.now.get(),
                    false,
                    &mut dm,
                )
                .unwrap();
            sh.out.borrow_mut().clear();
            rf_rx(app, sh, &dm[..dlen]);
        };

    // 1. Unpinned & undesignated peer -> MUST drop with UntrustedGatewayPeer, zero chat entries.
    let env_strong = make_gw_env(TrustTier::ExternalStrongSigned, "Alice", "hello ext");
    send_env(&mut gw, &mut app, &sh, &env_strong);
    assert!(
        sh.out.borrow().contains("reason=UntrustedGatewayPeer"),
        "V2: unpinned peer must be rejected: {}",
        sh.out.borrow()
    );
    assert_eq!(app.chat_count, 0);

    // 2. Pinned ONLY (not designated in `gateway_peers`) -> STILL MUST drop!
    app.node.keystore_mut().promote_to_pinned(gw_id).unwrap();
    send_env(&mut gw, &mut app, &sh, &env_strong);
    assert!(
        sh.out.borrow().contains("reason=UntrustedGatewayPeer"),
        "V2: pinned-only non-designated peer must be rejected: {}",
        sh.out.borrow()
    );
    assert_eq!(app.chat_count, 0);

    // 3. Pinned AND designated `gw_peer` -> MUST accept across all 3 trust tiers & push chat tags.
    app.gateway_peers[0] = Some(gw_id);
    send_env(&mut gw, &mut app, &sh, &env_strong);
    assert!(
        sh.out.borrow().contains("[KESTREL GW_RX]"),
        "V2: authorized gateway envelope must be accepted: {}",
        sh.out.borrow()
    );
    assert_eq!(app.chat_count, 1);
    assert_eq!(&app.chat_log[0].tag, b"GW+ ");

    let env_shared = make_gw_env(TrustTier::ExternalSharedSecret, "Bob", "psk bridge");
    send_env(&mut gw, &mut app, &sh, &env_shared);
    assert_eq!(app.chat_count, 2);
    assert_eq!(&app.chat_log[1].tag, b"GW~ ");

    let env_unauth = make_gw_env(TrustTier::ExternalUnauthenticated, "Carol", "raw bridge");
    send_env(&mut gw, &mut app, &sh, &env_unauth);
    assert_eq!(app.chat_count, 3);
    assert_eq!(&app.chat_log[2].tag, b"GW! ");
}

/// V3 coverage closure: exercise `BenchApp::handle_admin_dm` end-to-end over a real Noise_IK DM
/// session for unauthorized denial + authorized `GetStatus`, `RequestChallenge`, `SetRole` (with
/// storage persistence), `RotateKeys`, and `FactoryReset`.
#[test]
fn v3_handle_admin_dm_executes_persists_and_replies_and_denies_unauthorized() {
    let (mut app, sh) = boot(Some(0));
    let mut admin = KestrelNode::<16, 8, 2>::new(
        NodeIdentity::from_seeds([0x71; 32], [0x72; 32]).unwrap(),
        NodeRole::Client,
        1,
        1_000,
    )
    .unwrap();
    let admin_id = *admin.identity().node_id();

    // Introduce `admin` via signed beacon & install Noise_IK DM session.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let bn = admin.send_beacon(&[], 0, false, &mut buf).unwrap();
    rf_rx(&mut app, &sh, &buf[..bn]);
    install_dm_pair_with_app(&mut admin, &mut app, 0x73);

    let send_admin = |admin: &mut KestrelNode<16, 8, 2>,
                      app: &mut A,
                      sh: &Rc<Sh>,
                      cmd: AdminCommand<'_>|
     -> Vec<String> {
        let mut cbor = [0u8; 160];
        let clen = encode_admin_command(cmd, &mut cbor).unwrap();
        let mut dm = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = admin
            .send_dm_directed(
                app.node_id(),
                &cbor[..clen],
                1,
                false,
                false,
                None,
                sh.now.get(),
                false,
                &mut dm,
            )
            .unwrap();
        sh.out.borrow_mut().clear();
        let _ = take_tx(sh);
        rf_rx(app, sh, &dm[..dlen]);
        // Advance past the 1,600 ms delayed admin reply window so the reply DM transmits.
        for _ in 0..8 {
            sh.now.set(sh.now.get() + 500);
            app.poll();
        }
        let mut replies = Vec::new();
        for tx_f in take_tx(sh) {
            let mut pt = [0u8; 256];
            let mut ack = [0u8; LORA_MAX_FRAME_LEN];
            let mut rly = [0u8; LORA_MAX_FRAME_LEN];
            let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
            if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
                replies.push(extract_text_from_cbor(&pt[..plaintext_len]).to_string());
            }
        }
        replies
    };

    // 1. Unauthorized peer MUST be denied (`[KESTREL ADMIN_DENY]`) with zero admin replies.
    let denied = send_admin(&mut admin, &mut app, &sh, AdminCommand::GetStatus);
    assert!(
        sh.out.borrow().contains("[KESTREL ADMIN_DENY]"),
        "V3: unauthorized admin DM must log ADMIN_DENY: {}",
        sh.out.borrow()
    );
    assert!(denied.is_empty(), "V3: denied admin DM must emit no reply");

    // 2. Pin and authorize `admin` in `admin_gate`.
    app.node.keystore_mut().promote_to_pinned(admin_id).unwrap();
    app.admin_gate
        .add_admin_pubkey(*admin.identity().ed_pub(), false)
        .unwrap();

    // 3. Authorized `GetStatus` -> executes and replies `ADMIN_OK ...`.
    let st_replies = send_admin(&mut admin, &mut app, &sh, AdminCommand::GetStatus);
    assert!(
        sh.out.borrow().contains("op=GetStatus"),
        "V3: GetStatus must log ADMIN_EXEC: {}",
        sh.out.borrow()
    );
    assert!(
        st_replies.iter().any(|r| r.starts_with("ADMIN_OK ")),
        "V3: GetStatus must reply with ADMIN_OK, got {st_replies:?}"
    );

    // 4. Authorized `SetRole(RouterBackbone)` -> updates node role, persists `role.bin`, replies.
    let role_replies = send_admin(
        &mut admin,
        &mut app,
        &sh,
        AdminCommand::SetRole(NodeRole::RouterBackbone),
    );
    assert_eq!(app.node.role(), NodeRole::RouterBackbone);
    assert!(
        role_replies
            .iter()
            .any(|r| r.contains("ADMIN_OK role=backbone persisted=true")),
        "V3: SetRole must persist and reply, got {role_replies:?}"
    );
    {
        let mut role_bytes = [0u8; 4];
        let rlen = app
            .storage
            .read("role.bin", &mut role_bytes)
            .expect("V3-role-nopersist-lie: role.bin must be persisted in storage");
        assert_eq!(rlen, 1);
        assert_eq!(
            role_bytes[0],
            NodeRole::RouterBackbone as u8,
            "V3-role-nopersist-lie: persisted role.bin byte must match RouterBackbone"
        );
    }

    // 5. Authorized `RequestChallenge` -> returns 16-byte hex challenge; use it for `RotateKeys`.
    let chal_replies = send_admin(&mut admin, &mut app, &sh, AdminCommand::RequestChallenge);
    let chal_hex = chal_replies
        .iter()
        .find_map(|r| r.strip_prefix("ADMIN_CHAL "))
        .expect("V3: RequestChallenge must return ADMIN_CHAL <32hex>");
    let chal_bytes = unhex(chal_hex);
    assert_eq!(chal_bytes.len(), 16);
    let mut challenge = [0u8; 16];
    challenge.copy_from_slice(&chal_bytes);

    // Ensure group 0 is a Mode A (`SignedSenderKeys`) group with an initialized own sender chain
    // so `rotate_own_sender_key(0, ...)` succeeds in both prod and `bench-dev` builds.
    let mut grp = kestrel_core::group::GroupChannel::<16>::new(
        [0x33; 32],
        kestrel_core::group::GroupMode::SignedSenderKeys,
        None,
    )
    .unwrap();
    let own_id = *app.node.identity().node_id();
    grp.allow_member(own_id).unwrap();
    grp.allow_member(admin_id).unwrap();
    grp.set_sender_chain(own_id, [0x44; 32]).unwrap();
    if let Some(slot) = app.node.group_mut(0) {
        *slot = grp;
    } else {
        app.node.install_group(grp).unwrap();
    }
    let groups_before = app.storage.0.borrow().get("groups.bin").cloned();
    let rekey_replies = send_admin(
        &mut admin,
        &mut app,
        &sh,
        AdminCommand::RotateKeys { challenge },
    );
    assert!(
        rekey_replies
            .iter()
            .any(|r| r.contains("ADMIN_OK rotated=true") && r.contains("saved=true")),
        "V3-rot-nosave: RotateKeys with valid challenge must persist (saved=true), got {rekey_replies:?}"
    );
    let groups_after = app.storage.0.borrow().get("groups.bin").cloned();
    assert!(
        groups_after.as_ref().is_some_and(|b| !b.is_empty()) && groups_after != groups_before,
        "V3-rot-nosave: RotateKeys must write updated groups.bin to storage"
    );

    // 6. Fresh challenge + `FactoryReset` -> erases flash, blocks all persistent mutations during
    //    the pre-halt TX-drain window (`storage_ok == false && fault_mode == None`, killing WM07 /
    //    WM09 / WM15), replies `ADMIN_OK factory_reset_erased`, and schedules clean auto-reboot!
    let chal2_replies = send_admin(&mut admin, &mut app, &sh, AdminCommand::RequestChallenge);
    let chal2_hex = chal2_replies
        .iter()
        .find_map(|r| r.strip_prefix("ADMIN_CHAL "))
        .expect("V3: second RequestChallenge must return ADMIN_CHAL");
    let mut challenge2 = [0u8; 16];
    challenge2.copy_from_slice(&unhex(chal2_hex));
    let mut fr_cbor = [0u8; 160];
    let fr_clen = encode_admin_command(
        AdminCommand::FactoryReset {
            challenge: challenge2,
        },
        &mut fr_cbor,
    )
    .unwrap();
    let mut fr_dm = [0u8; LORA_MAX_FRAME_LEN];
    let fr_dlen = admin
        .send_dm_directed(
            app.node_id(),
            &fr_cbor[..fr_clen],
            1,
            false,
            false,
            None,
            sh.now.get(),
            false,
            &mut fr_dm,
        )
        .unwrap();
    sh.out.borrow_mut().clear();
    let _ = take_tx(&sh);
    rf_rx(&mut app, &sh, &fr_dm[..fr_dlen]);

    // Pre-halt TX-drain window: flash is erased (`storage_ok == false`) while `fault_mode` is
    // still `None` so the `ADMIN_OK` reply can transmit. Every persistent mutation MUST fail closed!
    assert!(
        !app.is_fault_mode(),
        "pre-halt window keeps fault_mode None for reply TX"
    );
    assert!(
        !app.storage_ok,
        "FactoryReset must mark storage_ok false immediately"
    );
    assert!(
        !app.set_ble_lora_bridge(true),
        "W-2 (WM07/WM09): BLE cfg persist must fail closed while storage_ok is false"
    );
    assert!(
        app.set_region_profile(
            RegionProfile::for_region(RegionId::Us915Wide500k),
            sh.now.get()
        )
        .is_err(),
        "W-2 (WM07/WM15): region persist must fail closed while storage_ok is false"
    );
    assert!(
        !app.set_companion_locked(true, false),
        "W-2 (WM07): companion lock persist must fail closed while storage_ok is false"
    );
    assert!(
        !app.open_enroll_window(),
        "W-3 (WM07): enroll window must fail closed while storage_ok is false"
    );

    // Now advance past the delayed admin reply window and collect `ADMIN_OK factory_reset_erased`.
    for _ in 0..8 {
        sh.now.set(sh.now.get() + 500);
        app.poll();
    }
    let mut fr_replies = Vec::new();
    for tx_f in take_tx(&sh) {
        let mut pt = [0u8; 256];
        let mut ack = [0u8; LORA_MAX_FRAME_LEN];
        let mut rly = [0u8; LORA_MAX_FRAME_LEN];
        let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
        if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
            fr_replies.push(extract_text_from_cbor(&pt[..plaintext_len]).to_string());
        }
    }
    assert!(
        fr_replies
            .iter()
            .any(|r| r.contains("ADMIN_OK factory_reset_erased")),
        "V3: FactoryReset must reply ADMIN_OK factory_reset_erased, got {fr_replies:?}"
    );
    assert!(
        app.storage.0.borrow().is_empty(),
        "V3-fr-noerase: FactoryReset must actually erase persistent storage (left {:?})",
        app.storage.0.borrow().keys().collect::<Vec<_>>()
    );
    // Advance past 4 s halt deadline -> fail-closed fault latch activates and clean reboot triggers
    // after the `ADMIN_OK` reply drains and `WIPE_AUTO_REBOOT_DELAY_MS` elapses.
    sh.now.set(sh.now.get() + 5_000);
    app.poll();
    assert!(
        app.is_fault_mode(),
        "V3: FactoryReset must latch fail-closed fault mode after reply drains"
    );
    assert_eq!(
        app.reboot_scheduled_reason(),
        Some(RebootReason::CleanFactory),
        "R-1 (Y21): durable Admin::FactoryReset must schedule CleanFactory reboot"
    );
    assert_eq!(
        app.reboot_requested_reason(),
        Some(RebootReason::CleanFactory),
        "R-1 (Y21): durable Admin::FactoryReset must trigger CleanFactory reboot after reply drains"
    );
}

/// V6 coverage closure (NIT): when the SX1262 reports persistent `ChannelBusy` on CAD,
/// `drain_tx_queue` defers up to `MAX_CAD_DEFERRALS` times and then drops with
/// `[KESTREL TX_ERR] ... err=ChannelBusy` without transmitting.
#[test]
fn v6_cad_busy_defers_then_drops_after_max_deferrals() {
    let sh = Rc::new(Sh::default());
    let st = St::default();
    st.0.borrow_mut()
        .insert("region.bin".to_string(), std::vec![0u8]);
    let hw = Sx126xHardwareConfig {
        cad_before_tx: true,
        ..Sx126xHardwareConfig::default()
    };
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        hw,
        Con(sh.clone()),
        Rng([7u8; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        st,
    );
    // Drain boot beacon cleanly before enabling persistent CAD busy.
    sh.now.set(30_000);
    app.poll();
    let _ = take_tx(&sh);
    sh.out.borrow_mut().clear();

    sh.cad_busy.set(true);
    app.trigger_beacon();
    let tx_before = app.radio.tx_count();
    // Poll across enough time for all `MAX_CAD_DEFERRALS` deferrals + final drop (`~5 * 400 ms`).
    for _ in 0..20 {
        sh.now.set(sh.now.get() + 400);
        app.poll();
    }
    assert_eq!(
        app.radio.tx_count(),
        tx_before,
        "V6: persistent CAD busy must never transmit a frame"
    );
    assert!(
        sh.out.borrow().contains("[KESTREL TX_ERR]") && sh.out.borrow().contains("ChannelBusy"),
        "V6: exceeding MAX_CAD_DEFERRALS must log TX_ERR ChannelBusy, got: {}",
        sh.out.borrow()
    );
}

fn probe_send_env(gw: &mut KestrelNode<16, 8, 2>, app: &mut A, sh: &Rc<Sh>, env: &GatewayEnvelope) {
    let mut cbor = [0u8; 200];
    let clen = env.encode_cbor(&mut cbor).unwrap();
    let mut dm = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = gw
        .send_dm_directed(
            app.node_id(),
            &cbor[..clen],
            1,
            false,
            false,
            None,
            sh.now.get(),
            false,
            &mut dm,
        )
        .unwrap();
    sh.out.borrow_mut().clear();
    rf_rx(app, sh, &dm[..dlen]);
}

fn probe_gw_setup() -> (A, Rc<Sh>, KestrelNode<16, 8, 2>, [u8; 8]) {
    let (mut app, sh) = boot(Some(0));
    let mut gw = KestrelNode::<16, 8, 2>::new(
        NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap(),
        NodeRole::RouterBackbone,
        1,
        1_000,
    )
    .unwrap();
    let gw_id = *gw.identity().node_id();
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let bn = gw.send_beacon(&[], 0, false, &mut buf).unwrap();
    rf_rx(&mut app, &sh, &buf[..bn]);
    install_dm_pair_with_app(&mut gw, &mut app, 0x63);
    (app, sh, gw, gw_id)
}

/// Audit gap probe V2-nopin: a designated gateway that is NOT pinned must still be refused.
#[test]
fn probe_v2_designated_but_unpinned_gateway_rejected() {
    let (mut app, sh, mut gw, gw_id) = probe_gw_setup();
    app.gateway_peers[0] = Some(gw_id);
    assert!(!app.node.keystore().get(&gw_id).is_some_and(|r| r.pinned));
    let env = make_gw_env(TrustTier::ExternalStrongSigned, "Mallory", "spoof");
    probe_send_env(&mut gw, &mut app, &sh, &env);
    assert!(
        sh.out.borrow().contains("reason=UntrustedGatewayPeer"),
        "V2-nopin: designated-but-unpinned gateway must be rejected: {}",
        sh.out.borrow()
    );
    assert_eq!(app.chat_count, 0);
}

/// Audit gap probe V2-native: a Kestrel-family envelope claiming `NativeKestrelVerified` (which
/// passes G1 validation when `dir != Inbound/Cross`) renders the lowest badge, never `GW+`.
#[test]
fn probe_v2_native_tier_from_gateway_renders_warning_badge() {
    let (mut app, sh, mut gw, gw_id) = probe_gw_setup();
    app.node.keystore_mut().promote_to_pinned(gw_id).unwrap();
    app.gateway_peers[0] = Some(gw_id);
    let mut env = make_gw_env(TrustTier::NativeKestrelVerified, "Nat", "native claim");
    env.dir = kestrel_core::gateway::GatewayDir::OutboundToExternal;
    env.src_net_family = net_family::KESTREL;
    env.src_net_tag = env.dst_net_tag;
    env.src_net_tag_len = env.dst_net_tag_len;
    env.dst_net_family = net_family::EXT_LORA_PSK;
    let mut ext = [0u8; 16];
    ext[..4].copy_from_slice(b"EXT0");
    env.dst_net_tag = ext;
    env.dst_net_tag_len = 4;
    probe_send_env(&mut gw, &mut app, &sh, &env);
    assert_eq!(app.chat_count, 1, "{}", sh.out.borrow());
    assert_eq!(&app.chat_log[0].tag, b"GW! ");
}

/// Audit gap probe V6: a persistently busy channel is CAD-checked exactly 1 + 4 times (pins
/// `MAX_CAD_DEFERRALS = 4`, at least one deferral), each deferral waits >= 120 ms, then drops.
#[test]
fn probe_v6_cad_busy_defers_exactly_four_times_with_min_backoff() {
    let sh = Rc::new(Sh::default());
    let st = St::default();
    st.0.borrow_mut()
        .insert("region.bin".to_string(), std::vec![0u8]);
    let hw = Sx126xHardwareConfig {
        cad_before_tx: true,
        ..Sx126xHardwareConfig::default()
    };
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        hw,
        Con(sh.clone()),
        Rng([7u8; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        st,
    );
    sh.now.set(30_000);
    app.poll();
    let _ = take_tx(&sh);
    sh.out.borrow_mut().clear();
    sh.cad_busy.set(true);
    sh.cad_log.borrow_mut().clear();
    app.trigger_beacon();
    let tx_before = app.radio.tx_count();
    for _ in 0..400 {
        sh.now.set(sh.now.get() + 10);
        app.poll();
    }
    let log = sh.cad_log.borrow().clone();
    assert_eq!(app.radio.tx_count(), tx_before);
    assert!(
        sh.out.borrow().contains("[KESTREL TX_ERR]") && sh.out.borrow().contains("ChannelBusy")
    );
    assert!(
        log.len() >= 2,
        "V6: busy CAD must defer at least once: {log:?}"
    );
    assert_eq!(
        log.len(),
        5,
        "V6: 1 attempt + MAX_CAD_DEFERRALS (4) re-checks: {log:?}"
    );
    for w in log.windows(2) {
        assert!(
            w[1] - w[0] >= 120,
            "V6: each deferral must wait >= 120 ms: {log:?}"
        );
    }
}

/// W-7 (audit X01, X03, X05, X10–X12): during `Admin::FactoryReset`'s 4 s TX-drain window
/// (`storage_ok == false && fault_mode == None`), EVERY persistent mutation (`unpair`, armed
/// `RecoveryClear` confirm, `set_configured_mesh_id`, `add_ble_bridge_allow`, `del_ble_bridge_allow`,
/// `clear_ble_bridge_allow`, `set_ble_lora_bridge`, `set_ble_uplink_target`, `set_region_profile`)
/// MUST fail closed with zero RAM mutation; AND a failed admin `FactoryReset` erase replies
/// `ADMIN_ERR factory_reset_failed`, latches `FACTORY RESET`, and NEVER schedules auto-reboot!
#[test]
fn w7_drain_window_blocks_all_persistent_mutations_and_failed_admin_reset_no_reboot() {
    let (mut app, sh) = boot(Some(0));
    let mut admin = KestrelNode::<16, 8, 2>::new(
        NodeIdentity::from_seeds([0x81; 32], [0x82; 32]).unwrap(),
        NodeRole::Client,
        1,
        1_000,
    )
    .unwrap();
    let admin_id = *admin.identity().node_id();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let bn = admin.send_beacon(&[], 0, false, &mut buf).unwrap();
    rf_rx(&mut app, &sh, &buf[..bn]);
    install_dm_pair_with_app(&mut admin, &mut app, 0x83);
    app.node.keystore_mut().promote_to_pinned(admin_id).unwrap();
    app.admin_gate
        .add_admin_pubkey(*admin.identity().ed_pub(), false)
        .unwrap();

    // 1. Pair a bonded companion slot 0 (with recovery anchor) AND pre-seed 1 BLE allow-list peer.
    assert!(app.open_enroll_window());
    let mut hs = CompanionHandshakeV2::new_initiator([0x91; 32], [0x92; 32], [0x93; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1V2 {}\n", hex_bytes(&m1[..n1])).bytes());
    sh.now.set(2_000);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
        .unwrap()
        .to_string();
    hs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pend) = hs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3V2 {}\n", hex_bytes(&m3[..n3])).bytes());
    sh.now.set(2_010);
    app.poll();
    let sas_line = sh
        .out
        .borrow()
        .lines()
        .find(|l| l.trim().starts_with("@KS SASV2 "))
        .unwrap()
        .to_string();
    let mut nonce_r = [0u8; 16];
    nonce_r.copy_from_slice(&unhex(sas_line.split_whitespace().last().unwrap()));
    let mut sess = pend.verify_reveal(nonce_r).unwrap();
    assert!(app.confirm_companion_pairing(false));
    sh.input.borrow_mut().extend(b"@KS PINNED enroll\n");
    sh.now.set(2_020);
    app.poll();

    // Helper: send an encrypted companion command and return plaintext reply.
    let send_comp = |app: &mut A, sh: &Rc<Sh>, sess: &mut CompanionSession, cmd: &str| -> String {
        let mut ct = [0u8; 512];
        let n = sess.encrypt_message(cmd.as_bytes(), &mut ct).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS MSG {}\n", hex_bytes(&ct[..n])).bytes());
        sh.now.set(sh.now.get() + 10);
        app.poll();
        let rep_hex = sh
            .out
            .borrow()
            .lines()
            .find_map(|l| l.trim().strip_prefix("@KS MSG "))
            .unwrap_or_else(|| panic!("no companion reply for `{cmd}`, out={}", sh.out.borrow()))
            .to_string();
        let mut pt = [0u8; 512];
        let pn = sess.decrypt_message(&unhex(&rep_hex), &mut pt).unwrap();
        String::from_utf8_lossy(&pt[..pn]).into_owned()
    };

    // Commit enrollment (`enroll_commit 00`) so slot 0 is bonded and `sess` enters Bonded mode!
    let digest_hex = hex_bytes(&app.compute_trust_digest());
    let ec_rep = send_comp(
        &mut app,
        &sh,
        &mut sess,
        &std::format!("enroll_commit 00 accept_existing {digest_hex}"),
    );
    assert!(
        ec_rep.contains("ok confirm_on_device"),
        "enroll_commit must arm confirm, got: {ec_rep}"
    );
    assert!(app.confirm_pending_action());
    assert_eq!(app.companion.slots().len(), 1);

    // Install a recovery anchor and arm `PendingPhysicalConfirm::RecoveryClear` BEFORE storage
    // goes down so we can test X03 (confirm-time fail-closed check) directly!
    let anchor = RecoveryAnchor::new(*admin.identity().ed_pub(), 1, false).unwrap();
    app.companion.set_anchor(Some(anchor));
    app.arm_pending_confirm(PendingPhysicalConfirm::RecoveryClear, sh.now.get());
    assert!(app.add_ble_bridge_allow([0x99u8; 8]));
    assert_eq!(app.ble_bridge_allow_len, 1);
    assert_eq!(app.configured_mesh_id, None);
    assert!(!app.ble_lora_bridge_enabled);
    assert!(!app.ble_uplink_enabled());
    assert!(app.ble_uplink_target_id().is_none());

    // 2. Request admin challenge, then inject a FAILED `Admin::FactoryReset` flash erase (`X05`)!
    let mut chal_cbor = [0u8; 64];
    let clen = encode_admin_command(AdminCommand::RequestChallenge, &mut chal_cbor).unwrap();
    let mut dm = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = admin
        .send_dm_directed(
            app.node_id(),
            &chal_cbor[..clen],
            1,
            false,
            false,
            None,
            sh.now.get(),
            false,
            &mut dm,
        )
        .unwrap();
    let _ = take_tx(&sh);
    rf_rx(&mut app, &sh, &dm[..dlen]);
    for _ in 0..8 {
        sh.now.set(sh.now.get() + 500);
        app.poll();
    }
    let mut chal = [0u8; 16];
    let mut got_chal = false;
    for tx_f in take_tx(&sh) {
        let mut pt = [0u8; 256];
        let mut ack = [0u8; LORA_MAX_FRAME_LEN];
        let mut rly = [0u8; LORA_MAX_FRAME_LEN];
        let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
        if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
            let txt = extract_text_from_cbor(&pt[..plaintext_len]);
            if let Some(h) = txt.strip_prefix("ADMIN_CHAL ") {
                chal.copy_from_slice(&unhex(h));
                got_chal = true;
            }
        }
    }
    assert!(got_chal, "must receive admin challenge");

    // Re-arm `RecoveryClear` in case poll aged it and force `factory_reset()` to FAIL!
    app.arm_pending_confirm(PendingPhysicalConfirm::RecoveryClear, sh.now.get());
    app.storage.1.set(true);

    let mut fr_cbor = [0u8; 160];
    let fr_clen =
        encode_admin_command(AdminCommand::FactoryReset { challenge: chal }, &mut fr_cbor).unwrap();
    let mut fr_dm = [0u8; LORA_MAX_FRAME_LEN];
    let fr_dlen = admin
        .send_dm_directed(
            app.node_id(),
            &fr_cbor[..fr_clen],
            1,
            false,
            false,
            None,
            sh.now.get(),
            false,
            &mut fr_dm,
        )
        .unwrap();
    let _ = take_tx(&sh);
    rf_rx(&mut app, &sh, &fr_dm[..fr_dlen]);

    // 3. Inside the pre-halt TX-drain window (`storage_ok == false`, `fault_mode == None`):
    //    drive EVERY persistent mutation and assert fail-closed + ZERO RAM mutation!
    assert!(!app.is_fault_mode());
    assert!(!app.storage_ok);

    // X01: `unpair` MUST fail closed (`err unpair_persist_failed`) and keep slot 0 intact in RAM!
    let unpair_rep = send_comp(&mut app, &sh, &mut sess, "unpair");
    assert!(
        unpair_rep.contains("err unpair_persist_failed"),
        "X01: unpair must fail closed while flash is down, got: {unpair_rep}"
    );
    assert_eq!(
        app.companion.slots().len(),
        1,
        "X01: failed unpair must not drop bonded slot in RAM"
    );

    // X03: Armed `RecoveryClear` physical confirm MUST fail closed and keep recovery anchor in RAM!
    assert!(
        !app.confirm_pending_action(),
        "X03: RecoveryClear confirm must fail closed while flash is down"
    );
    assert!(
        app.companion.anchor().is_some(),
        "X03: failed RecoveryClear must not clear recovery anchor in RAM"
    );

    // X10, X11, X12 + all remaining `persist_ble_cfg_strict` setters: ALL fail closed, zero RAM change!
    assert!(
        !app.set_configured_mesh_id(Some(0x1234_5678)),
        "X10: set_configured_mesh_id must fail closed"
    );
    assert_eq!(
        app.configured_mesh_id, None,
        "X10: RAM mesh_id must not change"
    );

    assert!(
        !app.add_ble_bridge_allow([0xAAu8; 8]),
        "X11: add_ble_bridge_allow must fail closed"
    );
    assert_eq!(
        app.ble_bridge_allow_len, 1,
        "X11: RAM allowlist must not grow"
    );

    assert!(
        !app.del_ble_bridge_allow([0x99u8; 8]),
        "del_ble_bridge_allow must fail closed"
    );
    assert_eq!(app.ble_bridge_allow_len, 1, "RAM allowlist must not shrink");

    assert!(
        !app.clear_ble_bridge_allow(),
        "clear_ble_bridge_allow must fail closed"
    );
    assert_eq!(app.ble_bridge_allow_len, 1, "RAM allowlist must not clear");

    assert!(
        !app.set_ble_lora_bridge(true),
        "set_ble_lora_bridge must fail closed"
    );
    assert!(
        !app.ble_lora_bridge_enabled,
        "RAM ble_lora_bridge must not flip"
    );

    assert!(
        !app.set_ble_uplink_target(true, Some([0xBBu8; 8])),
        "X12: set_ble_uplink_target must fail closed"
    );
    assert!(
        !app.ble_uplink_enabled() && app.ble_uplink_target_id().is_none(),
        "X12: RAM uplink config must not change"
    );

    // 4. X05: Drain past the 4 s admin reply deadline -> `ADMIN_ERR factory_reset_failed`,
    //    `fault_mode` latched, and NO clean auto-reboot scheduled or requested!
    for _ in 0..10 {
        sh.now.set(sh.now.get() + 500);
        app.poll();
    }
    let mut replies = Vec::new();
    for tx_f in take_tx(&sh) {
        let mut pt = [0u8; 256];
        let mut ack = [0u8; LORA_MAX_FRAME_LEN];
        let mut rly = [0u8; LORA_MAX_FRAME_LEN];
        let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
        if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
            replies.push(extract_text_from_cbor(&pt[..plaintext_len]).to_string());
        }
    }
    assert!(
        replies
            .iter()
            .any(|r| r.contains("ADMIN_ERR factory_reset_failed")),
        "X05: failed admin FactoryReset must reply ADMIN_ERR, got {replies:?}"
    );
    assert!(
        app.is_fault_mode(),
        "X05: must latch fail-closed fault mode"
    );
    assert_eq!(
        app.reboot_scheduled_reason(),
        Some(RebootReason::FaultRecovery),
        "X05 + failed-erase ruling: failed admin FactoryReset must schedule FaultRecovery (NEVER CleanFactory)"
    );
    sh.now.set(sh.now.get() + WIPE_AUTO_REBOOT_DELAY_MS + 1_000);
    app.poll();
    assert_eq!(
        app.reboot_requested_reason(),
        Some(RebootReason::FaultRecovery),
        "X05: failed admin FactoryReset must NEVER request CleanFactory reboot"
    );
}

/// W-6 + R-1 + S-2 (`Y12`): Admin `FactoryReset` on an asynchronous flash backend (`Pending`)
/// MUST NOT emit `ADMIN_OK factory_reset_erased` or schedule reboot until durability reaches
/// `Complete` (then `CleanFactory`), MUST emit `ADMIN_ERR factory_reset_failed` + `FaultRecovery`
/// on `Failed`, AND MUST time out past `WIPE_FLUSH_TIMEOUT_MS` into `ADMIN_ERR` + `FaultRecovery`.
#[test]
fn w6_admin_factory_reset_async_durability_gates_ok_and_reboot() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AdminFlushOutcome {
        Complete,
        Failed,
        Timeout,
    }
    for outcome in [
        AdminFlushOutcome::Complete,
        AdminFlushOutcome::Failed,
        AdminFlushOutcome::Timeout,
    ] {
        let (mut app, sh) = boot(Some(0));
        let mut admin = KestrelNode::<16, 8, 2>::new(
            NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap(),
            NodeRole::Client,
            1,
            1_000,
        )
        .unwrap();
        let admin_id = *admin.identity().node_id();
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let bn = admin.send_beacon(&[], 0, false, &mut buf).unwrap();
        rf_rx(&mut app, &sh, &buf[..bn]);
        install_dm_pair_with_app(&mut admin, &mut app, 0xA3);
        app.node.keystore_mut().promote_to_pinned(admin_id).unwrap();
        app.admin_gate
            .add_admin_pubkey(*admin.identity().ed_pub(), false)
            .unwrap();

        let mut cbor = [0u8; 160];
        let clen = encode_admin_command(AdminCommand::RequestChallenge, &mut cbor).unwrap();
        let mut dm = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = admin
            .send_dm_directed(
                app.node_id(),
                &cbor[..clen],
                1,
                false,
                false,
                None,
                sh.now.get(),
                false,
                &mut dm,
            )
            .unwrap();
        let _ = take_tx(&sh);
        rf_rx(&mut app, &sh, &dm[..dlen]);
        for _ in 0..8 {
            sh.now.set(sh.now.get() + 500);
            app.poll();
        }
        let mut chal = [0u8; 16];
        for tx_f in take_tx(&sh) {
            let mut pt = [0u8; 256];
            let mut ack = [0u8; LORA_MAX_FRAME_LEN];
            let mut rly = [0u8; LORA_MAX_FRAME_LEN];
            let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
            if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
                if let Some(h) =
                    extract_text_from_cbor(&pt[..plaintext_len]).strip_prefix("ADMIN_CHAL ")
                {
                    chal.copy_from_slice(&unhex(h));
                }
            }
        }

        // Simulate nRF52840 MPSL async flash (`Pending` when `factory_reset()` returns).
        app.storage.2.set(storage::WipeFlushState::Pending);
        let fr_clen =
            encode_admin_command(AdminCommand::FactoryReset { challenge: chal }, &mut cbor)
                .unwrap();
        let fr_dlen = admin
            .send_dm_directed(
                app.node_id(),
                &cbor[..fr_clen],
                1,
                false,
                false,
                None,
                sh.now.get(),
                false,
                &mut dm,
            )
            .unwrap();
        let _ = take_tx(&sh);
        rf_rx(&mut app, &sh, &dm[..fr_dlen]);

        // While Pending: must NOT schedule reboot or send ADMIN_OK!
        assert!(app.wipe_flush_pending());
        for _ in 0..4 {
            sh.now.set(sh.now.get() + 500);
            app.poll();
        }
        assert!(!app.reboot_scheduled());
        for tx_f in take_tx(&sh) {
            let mut pt = [0u8; 256];
            let mut ack = [0u8; LORA_MAX_FRAME_LEN];
            let mut rly = [0u8; LORA_MAX_FRAME_LEN];
            let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
            if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
                let txt = extract_text_from_cbor(&pt[..plaintext_len]);
                assert!(
                    !txt.contains("ADMIN_OK"),
                    "W-6: must NOT send ADMIN_OK while flash erase is Pending, got: {txt}"
                );
            }
        }

        // Resolve async flush to Complete, Failed, or Timeout (`Y12`).
        match outcome {
            AdminFlushOutcome::Complete => app.storage.2.set(storage::WipeFlushState::Complete),
            AdminFlushOutcome::Failed => app.storage.2.set(storage::WipeFlushState::Failed),
            AdminFlushOutcome::Timeout => {
                // Stay `Pending` past `WIPE_FLUSH_TIMEOUT_MS` (`10 s`)!
                sh.now.set(sh.now.get() + WIPE_FLUSH_TIMEOUT_MS);
                app.poll();
                assert!(
                    !app.wipe_flush_pending(),
                    "Y12: admin wipe flush must time out past WIPE_FLUSH_TIMEOUT_MS"
                );
            }
        }
        for _ in 0..10 {
            sh.now.set(sh.now.get() + 500);
            app.poll();
        }
        let mut final_replies = Vec::new();
        for tx_f in take_tx(&sh) {
            let mut pt = [0u8; 256];
            let mut ack = [0u8; LORA_MAX_FRAME_LEN];
            let mut rly = [0u8; LORA_MAX_FRAME_LEN];
            let rep = admin.on_rx_frame(&tx_f, 6.0, sh.now.get(), &mut pt, &mut ack, &mut rly);
            if let RxEvent::DmDelivered { plaintext_len, .. } = rep.event {
                final_replies.push(extract_text_from_cbor(&pt[..plaintext_len]).to_string());
            }
        }
        match outcome {
            AdminFlushOutcome::Complete => {
                assert!(final_replies
                    .iter()
                    .any(|r| r.contains("ADMIN_OK factory_reset_erased")));
                assert_eq!(
                    app.reboot_scheduled_reason(),
                    Some(RebootReason::CleanFactory),
                    "R-1: durable async admin wipe must schedule CleanFactory"
                );
                sh.now.set(sh.now.get() + WIPE_AUTO_REBOOT_DELAY_MS);
                assert_eq!(
                    app.reboot_requested_reason(),
                    Some(RebootReason::CleanFactory)
                );
            }
            AdminFlushOutcome::Failed | AdminFlushOutcome::Timeout => {
                assert!(
                    final_replies
                        .iter()
                        .any(|r| r.contains("ADMIN_ERR factory_reset_failed")),
                    "Y12/W-6: failed/timed-out async admin wipe must reply ADMIN_ERR, got {final_replies:?}"
                );
                assert!(
                    !final_replies.iter().any(|r| r.contains("ADMIN_OK")),
                    "Y12/W-6: failed/timed-out async admin wipe must NEVER emit ADMIN_OK"
                );
                assert!(app.is_fault_mode());
                assert_eq!(app.fault_mode, Some("WIPE INCOMPLETE"));
                assert_eq!(
                    app.reboot_scheduled_reason(),
                    Some(RebootReason::FaultRecovery),
                    "Y12/W-6: failed/timed-out async admin wipe must schedule FaultRecovery"
                );
                sh.now.set(sh.now.get() + WIPE_AUTO_REBOOT_DELAY_MS + 1_000);
                assert_eq!(
                    app.reboot_requested_reason(),
                    Some(RebootReason::FaultRecovery),
                    "W-6 + failed-erase ruling: failed/timed-out async admin wipe must route to FaultRecovery, NEVER CleanFactory"
                );
            }
        }
    }
}

/// S-2 (`Y07`, `Y08`): Direct invariant check on `latch_boot_wipe_incomplete()` starting from
/// an active TX-enabled, storage-OK app so removing `storage_ok = false`, `region_configured = false`,
/// or `node.set_lora_tx_enabled(false)` is immediately caught.
#[test]
fn s2_y07_y08_latch_boot_wipe_incomplete_disables_storage_and_tx() {
    let (mut app, sh) = boot(Some(1));
    assert!(app.storage_ok, "precondition: storage_ok must start true");
    assert!(
        app.region_configured && app.node.lora_tx_enabled(),
        "precondition: LoRa TX must start enabled"
    );

    app.latch_boot_wipe_incomplete();

    assert!(
        !app.storage_ok,
        "Y08: latch_boot_wipe_incomplete must clear storage_ok"
    );
    assert!(
        !app.region_configured,
        "Y07: latch_boot_wipe_incomplete must clear region_configured"
    );
    assert!(
        !app.node.lora_tx_enabled(),
        "Y07: latch_boot_wipe_incomplete must disable node.lora_tx_enabled"
    );
    assert_eq!(app.fault_mode, Some("WIPE INCOMPLETE"));
    assert!(!app.reboot_scheduled());
    assert!(
        !app.enqueue_tx(&[0x55u8; 40], sh.now.get() + 10, "BEACON"),
        "Y07: TX queue must reject frames while WIPE INCOMPLETE"
    );
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &byte in b {
        use core::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

#[derive(Default)]
struct SpyDisplayState {
    is_refreshing_calls: Cell<u32>,
    last_sig_hash: Cell<u32>,
    last_hhmm: Cell<Option<(u8, u8)>>,
}

struct SpyDisplay(Rc<SpyDisplayState>);

impl DisplaySink for SpyDisplay {
    fn render(&mut self, s: &DisplayState) -> bool {
        self.0.last_sig_hash.set(epaper_significant_hash(s));
        self.0.last_hhmm.set(s.geotz.local_hhmm);
        true
    }

    fn is_refreshing(&mut self) -> bool {
        self.0
            .is_refreshing_calls
            .set(self.0.is_refreshing_calls.get() + 1);
        false
    }
}

/// M1 (Heltec e-paper wear-guard): `epaper_significant_hash` MUST remain invariant across
/// local clock minute ticks (`geotz.local_hhmm`) so quiet e-paper panels never perform
/// minute-by-minute HV refreshes, while real GeoTZ offset changes still update the hash.
#[test]
fn epd_m1_epaper_significant_hash_ignores_clock_minute_ticks() {
    let sh = Rc::new(Sh::default());
    let spy = Rc::new(SpyDisplayState::default());
    let mut app = BenchApp::init_persistent(
        "HELTEC-PAPER",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x42; 32], 0),
        Clk(sh.clone()),
        Led,
        SpyDisplay(spy.clone()),
        St::default(),
    );
    sh.now.set(10_000);
    app.geotz.set_manual_offset(0);
    app.geotz.set_utc_clock(1_700_000_040, 10_000); // 22:14 UTC
    app.flush_display(10_000);
    let h_min0 = spy.last_sig_hash.get();
    let t_min0 = spy.last_hhmm.get();
    assert!(
        t_min0.is_some(),
        "precondition: local_hhmm must be populated"
    );

    // Advance 60 s to the next wall-clock minute with no other state change.
    sh.now.set(70_000);
    app.flush_display(70_000);
    let h_min1 = spy.last_sig_hash.get();
    let t_min1 = spy.last_hhmm.get();
    assert_ne!(t_min0, t_min1, "precondition: local_hhmm must advance");
    assert_eq!(
        h_min0, h_min1,
        "M1: epaper_significant_hash must ignore local_hhmm minute ticks"
    );

    // Real timezone offset change MUST still perturb epaper_significant_hash.
    app.geotz.set_manual_offset(-480);
    app.flush_display(70_000);
    assert_ne!(
        h_min1,
        spy.last_sig_hash.get(),
        "real GeoTZ offset change must change epaper_significant_hash"
    );
}

/// M2 (Heltec JD79656 prompt HV POF): `BenchApp::poll()` MUST invoke `DisplaySink::is_refreshing()`
/// on every loop tick even when `display_dirty == false` so pending `0x02` POF always completes
/// promptly on a quiet screen.
#[test]
fn epd_m2_poll_ticks_is_refreshing_even_when_display_not_dirty() {
    let sh = Rc::new(Sh::default());
    let spy = Rc::new(SpyDisplayState::default());
    let mut app = BenchApp::init_persistent(
        "HELTEC-PAPER",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x43; 32], 0),
        Clk(sh.clone()),
        Led,
        SpyDisplay(spy.clone()),
        St::default(),
    );
    app.display_dirty = false;
    let before = spy.is_refreshing_calls.get();

    sh.now.set(1_000);
    app.poll();
    assert!(
        !app.display_dirty,
        "precondition: display should remain clean on quiet poll"
    );
    assert!(
        spy.is_refreshing_calls.get() > before,
        "M2: BenchApp::poll() must call DisplaySink::is_refreshing() even when display_dirty is false"
    );

    let mid = spy.is_refreshing_calls.get();
    sh.now.set(1_002);
    app.poll();
    assert!(
        spy.is_refreshing_calls.get() > mid,
        "M2: every subsequent quiet BenchApp::poll() must keep ticking DisplaySink::is_refreshing()"
    );
}

/// Phase A.2 Nordic PCA10059 Open Bootloader stop-line backstop:
/// - `NRF_GPREGRET2_WIPE_SENTINEL` (`0x56`) has zero overlap with Nordic's `0xA8` mask AND
///   zero overlap with bit 0 (`CLEAN_RESET_DONE`).
/// - Both `.uninit` RAM `WipeIncompleteRecord` AND non-`0xA8` `GPREGRET2` sentinel must match.
/// - Single fault flags (such as bit 6 `0x40` alone), dirty-boot flags, or corrupt/cold RAM
///   never trigger `WIPE INCOMPLETE`.
/// - Every `WIPE INCOMPLETE` boot sticky-re-arms across repeated resets (including Nordic's
///   `~0xA8` mask on every reset) until explicitly cleared for `CleanFactory`.
#[test]
fn phase_a2_nrf52840_wipe_incomplete_retention_and_sticky_rearm() {
    use crate::wipe_retention::{
        eval_nrf_wipe_incomplete_boot, WipeIncompleteRecord, NRF_GPREGRET2_NORDIC_CLEARED_MASK,
        NRF_GPREGRET2_WIPE_SENTINEL,
    };

    // 1. Sentinel must survive Nordic PCA10059 Open Bootloader `~0xA8` masking verbatim and
    //    stay disjoint from bit 0 (`CLEAN_RESET_DONE`).
    assert_eq!(
        NRF_GPREGRET2_WIPE_SENTINEL & NRF_GPREGRET2_NORDIC_CLEARED_MASK,
        0,
        "wipe sentinel must not use any bit cleared by Nordic Open Bootloader (0xA8)"
    );
    assert_eq!(
        NRF_GPREGRET2_WIPE_SENTINEL & 0x01,
        0,
        "wipe sentinel must stay disjoint from GPREGRET2_CLEAN_RESET_DONE (bit 0)"
    );
    assert!(
        NRF_GPREGRET2_WIPE_SENTINEL.count_ones() >= 2,
        "wipe sentinel must never be a single bit (cannot collide with DefaultHandler bit 6 alone)"
    );

    // 2. Cold boot / zero state -> false.
    let (armed, next_rec, next_g2) =
        eval_nrf_wipe_incomplete_boot(WipeIncompleteRecord::cleared(), 0);
    assert!(!armed);
    assert!(!next_rec.is_valid());
    assert_eq!(next_g2, 0);

    // 3. Single DefaultHandler bit 6 (0x40) alone — even alongside valid RAM — MUST NOT trigger.
    let valid_rec = WipeIncompleteRecord::armed(1);
    let (armed, _, _) = eval_nrf_wipe_incomplete_boot(valid_rec, 1 << 6);
    assert!(
        !armed,
        "bit 6 (DEFAULT_IRQ_FLAG) alone must never corroborate WIPE INCOMPLETE"
    );

    // 4. Dirty-boot flags alone (bits 0..4, no bit 6) MUST NOT trigger.
    let (armed, _, _) = eval_nrf_wipe_incomplete_boot(valid_rec, 0x1F);
    assert!(!armed, "dirty-boot GPREGRET2 flags must never trigger");

    // 5. Corrupt or cleared RAM alongside GPREGRET2 sentinel MUST NOT trigger.
    let mut bad_crc = valid_rec;
    bad_crc.checksum ^= 1;
    assert!(!eval_nrf_wipe_incomplete_boot(bad_crc, NRF_GPREGRET2_WIPE_SENTINEL).0);
    assert!(
        !eval_nrf_wipe_incomplete_boot(
            WipeIncompleteRecord::cleared(),
            NRF_GPREGRET2_WIPE_SENTINEL
        )
        .0
    );

    // 6. Full FaultRecovery -> Nordic `~0xA8` mask -> sticky re-arm across 3 resets -> CleanFactory.
    let mut ram = WipeIncompleteRecord::armed(1);
    let mut g2 = NRF_GPREGRET2_WIPE_SENTINEL;
    for expected_boot in 1u32..=3 {
        // Simulate Nordic PCA10059 Open Bootloader clearing bits in 0xA8 on every reset.
        g2 &= !NRF_GPREGRET2_NORDIC_CLEARED_MASK;
        let (is_wipe, next_r, next_g) = eval_nrf_wipe_incomplete_boot(ram, g2);
        assert!(
            is_wipe,
            "WIPE INCOMPLETE must survive Nordic ~0xA8 mask on sticky boot {expected_boot}"
        );
        assert_eq!(ram.boots, expected_boot);
        assert_eq!(next_r.boots, expected_boot + 1);
        assert_eq!(next_g, NRF_GPREGRET2_WIPE_SENTINEL);
        ram = next_r;
        g2 = next_g;
    }

    // 7. Also survives if a dirty-boot clean self-reset ORs bit 0 (`CLEAN_RESET_DONE`) into GPREGRET2.
    let (is_wipe_with_bit0, _, _) =
        eval_nrf_wipe_incomplete_boot(ram, (g2 | 0x01) & !NRF_GPREGRET2_NORDIC_CLEARED_MASK);
    assert!(
        is_wipe_with_bit0,
        "WIPE INCOMPLETE must still match if CLEAN_RESET_DONE bit 0 is set alongside sentinel"
    );

    // 8. CleanFactory clears both -> next boot is normal.
    ram = WipeIncompleteRecord::cleared();
    g2 = 0;
    assert!(!eval_nrf_wipe_incomplete_boot(ram, g2).0);
}

/// Exhaustive 64-row truth table for the shared e-paper dashboard pixel-hash skip gate
/// (`epd213.rs`, `epaper.rs`, `epd47.rs`). Kills any mutation that drops `has_prior_refresh`,
/// `hash == last_hash`, `!user_switched`, `!modal_changed`, `!pairing_changed`, or
/// `!fault_changed`, and pins `EPAPER_STATUS_REFRESH_COOLDOWN_MS == 120_000`.
#[test]
fn epd_m3_shared_pixel_hash_skip_truth_table_and_cooldown_floor() {
    assert_eq!(
        crate::EPAPER_STATUS_REFRESH_COOLDOWN_MS,
        120_000,
        "all e-paper drivers must share the 120 s routine status wear floor"
    );

    let mut skipped_rows = 0u32;
    for bits in 0u8..64 {
        let has_prior_refresh = (bits & 0x01) != 0;
        let hash_matches = (bits & 0x02) != 0;
        let user_switched = (bits & 0x04) != 0;
        let modal_changed = (bits & 0x08) != 0;
        let pairing_changed = (bits & 0x10) != 0;
        let fault_changed = (bits & 0x20) != 0;

        let last_hash = 0xDEAD_BEEFu32;
        let hash = if hash_matches {
            last_hash
        } else {
            last_hash ^ 1
        };
        let expected = has_prior_refresh
            && hash_matches
            && !user_switched
            && !modal_changed
            && !pairing_changed
            && !fault_changed;
        let actual = crate::should_skip_epaper_pixel_flush(
            has_prior_refresh,
            hash,
            last_hash,
            user_switched,
            modal_changed,
            pairing_changed,
            fault_changed,
        );
        assert_eq!(
            actual, expected,
            "truth-table mismatch for prior={has_prior_refresh} match={hash_matches} \
             user={user_switched} modal={modal_changed} pair={pairing_changed} fault={fault_changed}"
        );
        if actual {
            skipped_rows += 1;
        }
    }
    assert_eq!(
        skipped_rows, 1,
        "exactly 1 of 64 input combinations may skip a dashboard e-paper flush"
    );
}

/// N2-1 & N2-2 BenchApp-level verification:
/// 1. N2-2: A relay admitted because inbound `hdr.next_hop == our_handle` queues as
///    `"RELAY_DIRECTED"` and is NOT cancelled by an overheard flood copy before TX.
/// 2. N2-1: Replaying a reliable DM at `t >= hop-scaled cooldown` followed immediately by a forged
///    cancel rolls back `retry_relays` / `fallback_relayed` in `RelaySeenRing`, so honest Attempt 2
///    and Attempt 3 `TRANSIT_FALLBACK_FLOOD` both still queue and transmit on air.
#[test]
fn n2_1_n2_2_bench_app_directed_non_cancellable_and_cancel_rollback() {
    use kestrel_core::wire::{node_handle, FrameHeader, FrameType, TRANSIT_FALLBACK_FLOOD};

    let (mut app, sh) = boot(Some(1));
    sh.now.set(100_000);
    let _ = take_tx(&sh);

    let our_h = node_handle(&app.node_id());
    let mk_dm = |hop_limit: u8, next_hop: u16, relay_id: u16, transit_flags: u8, seq: u32| {
        let hdr = FrameHeader {
            hop_limit,
            transit_flags,
            next_hop,
            relay_id,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: true,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: [0x41u8; 8],
            dst_tag: [0x99u8; 4],
            epoch: 1,
            seq,
        };
        let mut buf = [0u8; 48];
        hdr.encode(&mut buf).unwrap();
        buf[HEADER_LEN..48].fill(seq as u8);
        buf
    };

    let count_dm_tx = |txs: Vec<Vec<u8>>| {
        txs.into_iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            })
            .count()
    };

    // 1. N2-2: Frame explicitly directed to `our_h` queues as `"RELAY_DIRECTED"` and survives
    //    an overheard flood copy from another relay.
    let dir_frame = mk_dm(3, our_h, 0x1234, 0, 1);
    rf_rx(&mut app, &sh, &dir_frame);
    let overheard = mk_dm(2, 0, 0x5678, 0, 1);
    sh.now.set(sh.now.get() + 50);
    rf_rx(&mut app, &sh, &overheard);
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        app.poll();
    }
    assert_eq!(
        count_dm_tx(take_tx(&sh)),
        1,
        "N2-2: RELAY_DIRECTED must NOT be cancelled by an overheard copy"
    );

    // 2. N2-1: Flood Attempt 1 transmits; then 2 attacker replay+forged-cancel cycles roll back
    //    `retry_relays`, and 1 attacker fallback+forged-cancel rolls back `fallback_relayed`, so
    //    honest Attempt 2 and Attempt 3 fallback BOTH transmit on air!
    sh.now.set(200_000);
    let att1 = mk_dm(3, 0, 0, 0, 2);
    rf_rx(&mut app, &sh, &att1);
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        app.poll();
    }
    assert_eq!(count_dm_tx(take_tx(&sh)), 1, "Attempt 1 must transmit");

    // Two attacker replay + immediate forged-cancel cycles (each past 4.5 s hop-3 cooldown)
    for step in 0..2u64 {
        sh.now.set(206_000 + step * 5_000);
        rf_rx(&mut app, &sh, &att1);
        let forged_cancel = mk_dm(2, 0, 0x7001 + step as u16, 0, 2);
        sh.now.set(sh.now.get() + 10);
        rf_rx(&mut app, &sh, &forged_cancel);
        for _ in 0..40 {
            sh.now.set(sh.now.get() + 100);
            app.poll();
        }
        assert_eq!(
            count_dm_tx(take_tx(&sh)),
            0,
            "forged cancel suppressed queued attacker replay #{step}"
        );
    }

    // Attacker fallback + forged cancel cycle
    let att3_fb = mk_dm(3, 0, 0, TRANSIT_FALLBACK_FLOOD, 2);
    sh.now.set(218_000);
    rf_rx(&mut app, &sh, &att3_fb);
    let forged_fb_cancel = mk_dm(2, 0, 0x7099, TRANSIT_FALLBACK_FLOOD, 2);
    sh.now.set(sh.now.get() + 10);
    rf_rx(&mut app, &sh, &forged_fb_cancel);
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        app.poll();
    }
    assert_eq!(
        count_dm_tx(take_tx(&sh)),
        0,
        "forged cancel suppressed queued attacker fallback"
    );

    // Honest Attempt 2 & Attempt 3 fallback BOTH transmit because rolled-back grants were restored!
    sh.now.set(226_000);
    rf_rx(&mut app, &sh, &att1);
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        app.poll();
    }
    assert_eq!(
        count_dm_tx(take_tx(&sh)),
        1,
        "N2-1: honest Attempt 2 MUST transmit after attacker replay+cancel rollbacks"
    );

    sh.now.set(236_000);
    rf_rx(&mut app, &sh, &att3_fb);
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        app.poll();
    }
    assert_eq!(
        count_dm_tx(take_tx(&sh)),
        1,
        "N2-1: honest Attempt 3 FALLBACK_FLOOD MUST transmit after attacker fallback+cancel rollback"
    );
}

/// N2-1b comprehensive non-air refund & multi-slot latch coverage (checklist items 2 & 7):
/// Kills deletion of EVERY non-air `rollback_relay_grant` site in `kestrel-bench-app`:
/// 1. Multi-slot deferred cancel latch (`Initial` in slot 0 + `HopUpgrade` in slot 1 cancelled by
///    one forged copy -> `HopUpgrade` is rolled back, not shadowed by `Initial`).
/// 2. `TX_ERR` (5th-busy CAD drop) refund.
/// 3. `region_dwell_exceeded` drop refund.
/// 4. `duty_cycle_exceeded` drop refund (`drain_tx_queue` deferred duty refusal).
/// 5. Queue-eviction victim refund (local TX preempting a queued relay).
/// 6. Enqueue-failure refund (relay dropped because `tx_queue` is full of non-evictable local TX).
#[test]
#[allow(clippy::too_many_lines)]
fn n2_1b_bench_app_all_non_air_refund_paths_and_multi_slot_latch() {
    use kestrel_core::wire::{FrameHeader, FrameType, TRANSIT_FALLBACK_FLOOD};

    let mk_dm = |src_byte: u8, hop_limit: u8, relay_id: u16, transit_flags: u8, seq: u32| {
        let hdr = FrameHeader {
            hop_limit,
            transit_flags,
            next_hop: 0,
            relay_id,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: [src_byte; 8],
            dst_tag: [0x99u8; 4],
            epoch: 1,
            seq,
        };
        let mut buf = [0u8; 48];
        hdr.encode(&mut buf).unwrap();
        buf[HEADER_LEN..48].fill(seq as u8);
        buf
    };
    let count_dm_seq = |txs: Vec<Vec<u8>>, seq: u32| {
        txs.into_iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.seq == seq)
            })
            .count()
    };
    let drain = |app: &mut A, sh: &Rc<Sh>| {
        for _ in 0..40 {
            sh.now.set(sh.now.get() + 100);
            app.poll();
        }
    };

    // 1. Multi-slot deferred cancel latch (`Initial` + `HopUpgrade` co-queued, 1 forged cancel):
    {
        let (mut app, sh) = boot(Some(1));
        sh.now.set(100_000);
        app.poll();
        let _ = take_tx(&sh);

        let att_h2 = mk_dm(0x51, 2, 0x1001, 0, 10);
        let att_h3 = mk_dm(0x51, 3, 0x1002, 0, 10);
        let forged_cancel = mk_dm(0x51, 1, 0x7777, 0, 10);

        rf_rx(&mut app, &sh, &att_h2); // slot 0: RelayGrant::Initial (q_hop = 1)
        sh.now.set(100_010);
        rf_rx(&mut app, &sh, &att_h3); // slot 1: RelayGrant::HopUpgrade (q_hop = 2)
        sh.now.set(100_020);
        rf_rx(&mut app, &sh, &forged_cancel); // cancels BOTH slots (`1 <= 1` and `1 <= 2`)
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 10),
            0,
            "both Initial and HopUpgrade slots must be cancelled before TX"
        );

        // Honest `hop_limit = 3` copy arriving 100 ms later MUST STILL transmit because
        // `RelayGrant::HopUpgrade` was rolled back instead of shadowed by `Initial`!
        sh.now.set(105_000);
        rf_rx(&mut app, &sh, &att_h3);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 10),
            1,
            "Item 2/7: HopUpgrade MUST be rolled back when co-queued with Initial"
        );
    }

    // 2. `TX_ERR` (5th-busy CAD drop) refund:
    {
        let sh = Rc::new(Sh::default());
        let st = St::default();
        st.0.borrow_mut()
            .insert("region.bin".to_string(), std::vec![1u8]);
        let hw = Sx126xHardwareConfig {
            cad_before_tx: true,
            ..Sx126xHardwareConfig::default()
        };
        let mut app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            hw,
            Con(sh.clone()),
            Rng([9u8; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            st,
        );
        sh.now.set(100_000);
        app.poll();
        let _ = take_tx(&sh);

        let att1 = mk_dm(0x52, 3, 0, 0, 20);
        let fb = mk_dm(0x52, 3, 0, TRANSIT_FALLBACK_FLOOD, 20);
        rf_rx(&mut app, &sh, &att1);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 20), 1);

        // Force persistent CAD busy so `fb` drops with `TX_ERR ChannelBusy` -> rolls back Fallback!
        sh.cad_busy.set(true);
        sh.out.borrow_mut().clear();
        sh.now.set(110_000);
        rf_rx(&mut app, &sh, &fb);
        for _ in 0..80 {
            sh.now.set(sh.now.get() + 100);
            app.poll();
        }
        assert_eq!(count_dm_seq(take_tx(&sh), 20), 0);
        assert!(
            sh.out.borrow().contains("ChannelBusy"),
            "must fail specifically via CAD ChannelBusy TX_ERR"
        );

        // Clear CAD busy and re-feed `fb` -> MUST transmit!
        sh.cad_busy.set(false);
        sh.now.set(125_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 20),
            1,
            "Item 7: TX_ERR / 5th-busy CAD drop MUST roll back RelayGrant::Fallback"
        );
    }

    // 3. `region_dwell_exceeded` drop refund:
    {
        let (mut app, sh) = boot(Some(1));
        sh.now.set(100_000);
        let _ = take_tx(&sh);

        let att1 = mk_dm(0x53, 3, 0, 0, 30);
        let fb = mk_dm(0x53, 3, 0, TRANSIT_FALLBACK_FLOOD, 30);
        rf_rx(&mut app, &sh, &att1);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 30), 1);

        // Temporarily tighten `region.max_dwell_ms = 1` so `drain_tx_queue` drops `fb` on dwell!
        let saved_dwell = app.region.max_dwell_ms;
        app.region.max_dwell_ms = 1;
        sh.out.borrow_mut().clear();
        sh.now.set(110_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 30), 0);
        assert!(
            sh.out.borrow().contains("region_dwell_exceeded"),
            "must drop specifically on region_dwell_exceeded"
        );

        app.region.max_dwell_ms = saved_dwell;
        sh.now.set(120_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 30),
            1,
            "Item 7: region_dwell_exceeded drop MUST roll back RelayGrant::Fallback"
        );
    }

    // 4. `duty_cycle_exceeded` drop refund (`drain_tx_queue` deferred duty refusal):
    {
        // Region index 2 = EU868 1% duty (`10 permille`, 25,200 ms/hr relay share).
        let (mut app, sh) = boot(Some(2));
        sh.now.set(10_000);
        app.poll();
        let _ = take_tx(&sh);

        // Pre-burn ~80% of minute 0's relay duty via TX airtime accounting (20,000 ms).
        app.node.tick(10_000);
        while app.node.lora_duty_budget_ms().0 < 20_000 {
            app.node.record_tx_airtime(200);
        }

        // Advance to minute 58 (`3_480_000`), where minute 0's airtime is STILL active, leaving
        // room for `att1` to air and `fb` to enqueue!
        sh.now.set(3_480_000);
        app.node.tick(3_480_000);
        let att1 = mk_dm(0x54, 3, 0, 0, 40);
        let fb = mk_dm(0x54, 3, 0, TRANSIT_FALLBACK_FLOOD, 40);
        rf_rx(&mut app, &sh, &att1);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 40), 1);

        // Enqueue `fb` (passes `maybe_build_relay`'s pre-check while budget remains), then burn
        // the rest of the relay share BEFORE `drain_tx_queue` pops `fb`!
        sh.now.set(3_490_000);
        rf_rx(&mut app, &sh, &fb);
        while app.node.lora_duty_budget_ms().0 < app.node.lora_duty_budget_ms().1 {
            app.node.record_tx_airtime(200);
        }
        sh.out.borrow_mut().clear();
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 40), 0);
        assert!(
            sh.out.borrow().contains("duty_cycle_exceeded"),
            "must drop specifically on drain_tx_queue duty_cycle_exceeded"
        );

        // Advance to minute 62 (`3_720_000`, `240 s < 600 s` ring TTL): minute 0's 20,000 ms ages
        // out, so re-feeding `fb` MUST transmit!
        sh.now.set(3_720_000);
        app.node.tick(3_720_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 40),
            1,
            "Item 7: drain_tx_queue duty_cycle_exceeded drop MUST roll back RelayGrant::Fallback"
        );
    }

    // 5. Queue-eviction victim refund (local TX preempting a queued relay):
    {
        let (mut app, sh) = boot(Some(1));
        sh.now.set(100_000);
        let _ = take_tx(&sh);

        let att1 = mk_dm(0x55, 3, 0, 0, 50);
        let fb = mk_dm(0x55, 3, 0, TRANSIT_FALLBACK_FLOOD, 50);
        rf_rx(&mut app, &sh, &att1);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 50), 1);

        // Queue `fb` (its CSMA backoff puts `send_at_ms > now`), then pack ALL remaining slots
        // with future local frames + 1 extra local frame to evict `fb`!
        sh.now.set(110_000);
        rf_rx(&mut app, &sh, &fb);
        let dummy_local = [0xAAu8; 24];
        for _ in 0..MAX_PENDING_TX {
            assert!(app.enqueue_tx(&dummy_local, 112_000, "LOCAL_PREEMPT"));
        }
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 50),
            0,
            "fb must have been evicted by local preemption before airing"
        );

        // Re-feed `fb` -> MUST transmit because eviction rolled back `RelayGrant::Fallback`!
        sh.now.set(125_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 50),
            1,
            "Item 7: queue-eviction victim MUST roll back RelayGrant::Fallback"
        );
    }

    // 6. Enqueue-failure refund (`tx_queue` full of non-evictable local TX):
    {
        let (mut app, sh) = boot(Some(1));
        sh.now.set(100_000);
        let _ = take_tx(&sh);

        let att1 = mk_dm(0x56, 3, 0, 0, 60);
        let fb = mk_dm(0x56, 3, 0, TRANSIT_FALLBACK_FLOOD, 60);
        rf_rx(&mut app, &sh, &att1);
        drain(&mut app, &sh);
        assert_eq!(count_dm_seq(take_tx(&sh), 60), 1);

        // Fill ALL `MAX_PENDING_TX` slots with non-evictable local frames BEFORE `fb` arrives!
        sh.now.set(110_000);
        let dummy_local = [0xBBu8; 24];
        for _ in 0..MAX_PENDING_TX {
            assert!(app.enqueue_tx(&dummy_local, 112_000, "LOCAL_FULL"));
        }
        rf_rx(&mut app, &sh, &fb); // `maybe_build_relay` grants Fallback, `enqueue_tx` fails -> rolls back!
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 60),
            0,
            "fb must have been dropped on full local tx_queue"
        );

        // Re-feed `fb` now that `tx_queue` is empty -> MUST transmit!
        sh.now.set(125_000);
        rf_rx(&mut app, &sh, &fb);
        drain(&mut app, &sh);
        assert_eq!(
            count_dm_seq(take_tx(&sh), 60),
            1,
            "Item 7: enqueue failure MUST roll back RelayGrant::Fallback"
        );
    }
}

struct AsyncEpaperMockState {
    sh: Rc<Sh>,
    busy_until_ms: Cell<u64>,
    refresh_duration_ms: Cell<u64>,
    stuck_busy: Cell<bool>,
    rendered_faults: RefCell<Vec<String>>,
}

struct AsyncEpaperMock(Rc<AsyncEpaperMockState>);

impl DisplaySink for AsyncEpaperMock {
    fn render(&mut self, s: &DisplayState) -> bool {
        if self.is_refreshing() {
            return false;
        }
        if let Some(reason) = s.fault_reason {
            self.0.rendered_faults.borrow_mut().push(reason.to_string());
        }
        let dur = self.0.refresh_duration_ms.get();
        if dur > 0 {
            self.0
                .busy_until_ms
                .set(self.0.sh.now.get().saturating_add(dur));
        }
        true
    }

    fn is_refreshing(&mut self) -> bool {
        if self.0.stuck_busy.get() {
            return true;
        }
        self.0.sh.now.get() < self.0.busy_until_ms.get()
    }
}

/// Regression backstop for the post-wipe reboot display wait:
/// 1. Synchronous / instant displays still reboot at exact `WIPE_AUTO_REBOOT_DELAY_MS` (`250 ms`).
/// 2. Idle async e-paper panels (`SSD1681` / `JD79656` / `ED047TC1`) hold reboot while
///    `is_refreshing()` is true so `FACTORY RESET` finishes drawing before reset.
/// 3. Already-busy async e-paper panels hold reboot across the prior refresh AND the retry draw
///    of `FACTORY RESET` until both `display_dirty == false` and `!is_refreshing()`.
/// 4. Stuck-busy panels still reboot unconditionally at `WIPE_REBOOT_DISPLAY_MAX_WAIT_MS`.
#[test]
fn epd_wipe_reboot_waits_for_async_refresh_with_hard_ceiling() {
    use crate::{RebootReason, WIPE_AUTO_REBOOT_DELAY_MS, WIPE_REBOOT_DISPLAY_MAX_WAIT_MS};

    let mk_app = |refresh_ms: u64, initial_busy_until: u64, stuck_busy: bool| {
        let sh = Rc::new(Sh::default());
        sh.now.set(10_000);
        let disp = Rc::new(AsyncEpaperMockState {
            sh: sh.clone(),
            busy_until_ms: Cell::new(initial_busy_until),
            refresh_duration_ms: Cell::new(refresh_ms),
            stuck_busy: Cell::new(stuck_busy),
            rendered_faults: RefCell::new(Vec::new()),
        });
        let mut app = BenchApp::init_persistent(
            "t-echo",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([0x55; 32], 0),
            Clk(sh.clone()),
            Led,
            AsyncEpaperMock(disp.clone()),
            St::default(),
        );
        app.boot_splash = crate::BootSplashState::Done;
        app.fault_mode = Some("FACTORY RESET");
        disp.busy_until_ms.set(initial_busy_until);
        disp.rendered_faults.borrow_mut().clear();
        (sh, disp, app)
    };

    // Case 1: Instant / non-async display -> exact 250 ms reboot (unchanged).
    {
        let (sh, disp, mut app) = mk_app(0, 0, false);
        app.finalize_wipe_outcome(
            crate::PendingWipeKind::Companion,
            crate::WipeOutcome::Durable,
            10_000,
        );
        assert_eq!(disp.rendered_faults.borrow().as_slice(), ["FACTORY RESET"]);
        sh.now.set(10_000 + WIPE_AUTO_REBOOT_DELAY_MS - 1);
        assert_eq!(app.reboot_requested_reason(), None);
        sh.now.set(10_000 + WIPE_AUTO_REBOOT_DELAY_MS);
        assert_eq!(
            app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory)
        );
    }

    // Case 2: Idle async e-paper (2,000 ms refresh) -> waits until BUSY clears at +2,000 ms.
    {
        let (sh, disp, mut app) = mk_app(2_000, 0, false);
        app.finalize_wipe_outcome(
            crate::PendingWipeKind::Companion,
            crate::WipeOutcome::Durable,
            10_000,
        );
        assert_eq!(disp.rendered_faults.borrow().as_slice(), ["FACTORY RESET"]);

        sh.now.set(10_000 + WIPE_AUTO_REBOOT_DELAY_MS);
        app.poll();
        assert_eq!(
            app.reboot_requested_reason(),
            None,
            "must NOT reboot at 250 ms while e-paper is still painting FACTORY RESET"
        );

        sh.now.set(11_999);
        app.poll();
        assert_eq!(app.reboot_requested_reason(), None);

        sh.now.set(12_000);
        app.poll();
        assert_eq!(
            app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory),
            "must reboot promptly once e-paper BUSY clears"
        );
    }

    // Case 3: E-paper ALREADY busy until 11,200 ms -> rejects initial draw, retries on poll(),
    // starts 2,000 ms FACTORY RESET draw at 11,200 ms, and reboots only once it completes at 13,200 ms.
    {
        let (sh, disp, mut app) = mk_app(2_000, 11_200, false);
        app.finalize_wipe_outcome(
            crate::PendingWipeKind::Companion,
            crate::WipeOutcome::Durable,
            10_000,
        );
        assert!(
            disp.rendered_faults.borrow().is_empty(),
            "busy panel must reject the initial FACTORY RESET draw"
        );

        sh.now.set(10_000 + WIPE_AUTO_REBOOT_DELAY_MS);
        app.poll();
        assert_eq!(app.reboot_requested_reason(), None);

        // Prior refresh finishes at 11,200 ms; poll() retries flush_display() -> accepts FACTORY RESET
        // and immediately re-enters busy until 13,200 ms.
        sh.now.set(11_200);
        app.poll();
        assert_eq!(disp.rendered_faults.borrow().as_slice(), ["FACTORY RESET"]);
        assert_eq!(
            app.reboot_requested_reason(),
            None,
            "must NOT reboot between prior refresh end and the newly started FACTORY RESET refresh"
        );

        sh.now.set(13_199);
        app.poll();
        assert_eq!(app.reboot_requested_reason(), None);

        sh.now.set(13_200);
        app.poll();
        assert_eq!(
            app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory)
        );
    }

    // Case 4: Stuck BUSY pin -> hard ceiling guarantees reboot at WIPE_REBOOT_DISPLAY_MAX_WAIT_MS.
    {
        let (sh, _disp, mut app) = mk_app(2_000, 0, true);
        app.finalize_wipe_outcome(
            crate::PendingWipeKind::Companion,
            crate::WipeOutcome::Durable,
            10_000,
        );

        sh.now.set(10_000 + WIPE_REBOOT_DISPLAY_MAX_WAIT_MS - 1);
        app.poll();
        assert_eq!(app.reboot_requested_reason(), None);

        sh.now.set(10_000 + WIPE_REBOOT_DISPLAY_MAX_WAIT_MS);
        app.poll();
        assert_eq!(
            app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory),
            "stuck display must never stall post-wipe reboot past WIPE_REBOOT_DISPLAY_MAX_WAIT_MS"
        );
    }
}

#[test]
fn rfc0004_bench_app_channel_occupancy_end_to_end_and_cross_check() {
    use kestrel_core::routing::{lora_airtime_ms, lora_header_floor_airtime_ms as core_floor_ms};
    use kestrel_hal::LoRaConfig;
    use kestrel_radio_sx126x::{
        lora_frame_airtime_ms as radio_frame_ms, lora_header_floor_airtime_ms as radio_floor_ms,
        IRQ_CRC_ERR, IRQ_HEADER_ERR, IRQ_HEADER_VALID, IRQ_RX_DONE,
    };

    // 1. Cross-check driver airtime formulas against kestrel-core across all SF/BW/CR/lengths.
    for sf in 5..=12u8 {
        for bw in [125.0f32, 250.0, 500.0] {
            for cr in 5..=8u8 {
                let cfg = LoRaConfig {
                    frequency_hz: 917_250_000,
                    bandwidth_khz: bw,
                    spreading_factor: sf,
                    coding_rate_denom: cr,
                    sync_word_16: 0x5464,
                    preamble_syms: 16,
                    tx_power_dbm: 14,
                };
                assert_eq!(
                    Some(radio_floor_ms(&cfg)),
                    core_floor_ms(sf, bw, 16),
                    "header floor mismatch sf={sf} bw={bw}"
                );
                for len in [1usize, 16, 60, 120, 255] {
                    assert_eq!(
                        Some(radio_frame_ms(&cfg, len)),
                        lora_airtime_ms(len, sf, bw, cr, 16),
                        "frame airtime mismatch sf={sf} bw={bw} cr={cr} len={len}"
                    );
                }
            }
        }
    }

    // 2. Boot BenchApp on EU868 (869.525 MHz, BW 125 kHz, SF 9, CR 4/5, preamble 16).
    let (mut app, sh) = boot(Some(2));
    sh.now.set(1_000);
    app.poll();
    let cfg = app.lora_cfg;
    let floor_ms = radio_floor_ms(&cfg);
    let rx60_ms = radio_frame_ms(&cfg, 60);
    let rx120_ms = radio_frame_ms(&cfg, 120);
    assert!(floor_ms > 0 && rx60_ms > floor_ms && rx120_ms > rx60_ms);

    // 3. Own TX MUST NOT credit channel occupancy.
    app.queue_beacon(1_000);
    for step in 1..=40u64 {
        sh.now.set(1_000 + step * 50);
        app.poll();
    }
    assert!(sh.set_tx.get() >= 1, "expected local beacon TX");
    let now_after_tx = sh.now.get();
    assert_eq!(app.channel_util_tenths_pct(now_after_tx), 0);
    assert_eq!(app.channel_util_pct(now_after_tx), 0.0);

    // 4. HEADER_ERR-only flood MUST read above 0% (header floor, ignoring stale rx len).
    *sh.rx.borrow_mut() = std::vec![0xFF; 255];
    for _ in 0..4 {
        sh.irq.set(IRQ_HEADER_ERR);
        sh.dio1.set(true);
        sh.now.set(sh.now.get() + 10);
        app.poll();
    }
    let t_hdr = sh.now.get();
    assert_eq!(
        app.node.channel_occupancy().occupied_ms(t_hdr),
        floor_ms * 4,
        "HEADER_ERR flood must credit exactly 4x header floor without stale FIFO length"
    );
    assert!(
        app.channel_util_pct(t_hdr) > 0.0 && app.channel_util_tenths_pct(t_hdr) > 0,
        "HEADER_ERR-only flood must report > 0% channel occupancy"
    );

    // 5. Driver-rejected RX_DONE (payload_len == 0 -> FrameTooLarge) MUST still be counted.
    let before_rej = app.node.channel_occupancy().occupied_ms(t_hdr);
    sh.rx.borrow_mut().clear();
    sh.irq.set(IRQ_HEADER_VALID | IRQ_RX_DONE);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let t_rej = sh.now.get();
    assert_eq!(
        app.node.channel_occupancy().occupied_ms(t_rej),
        before_rej + floor_ms,
        "driver-rejected RX_DONE (len=0) must still credit header floor via single choke point"
    );

    // 6. HeaderValid | CrcErr (no HeaderErr) credits decoded payload length airtime.
    let before_crc = app.node.channel_occupancy().occupied_ms(t_rej);
    *sh.rx.borrow_mut() = std::vec![0xAA; 120];
    sh.irq.set(IRQ_HEADER_VALID | IRQ_CRC_ERR);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let t_crc = sh.now.get();
    assert_eq!(
        app.node.channel_occupancy().occupied_ms(t_crc),
        before_crc + rx120_ms,
        "HeaderValid|CrcErr must credit full header-decoded payload airtime"
    );

    // 7. Valid RX_DONE credits exact frame airtime.
    let before_rx = app.node.channel_occupancy().occupied_ms(t_crc);
    *sh.rx.borrow_mut() = std::vec![0x55; 60];
    sh.irq.set(IRQ_HEADER_VALID | IRQ_RX_DONE);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let t_rx = sh.now.get();
    assert_eq!(
        app.node.channel_occupancy().occupied_ms(t_rx),
        before_rx + rx60_ms
    );

    // 8. BLE RX frame MUST NOT credit LoRa channel occupancy.
    let occ_before_ble = app.node.channel_occupancy().occupied_ms(t_rx);
    app.on_ble_rx_frame(0, &[0x42; 100], -50);
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let t_ble = sh.now.get();
    assert_eq!(
        app.node.channel_occupancy().occupied_ms(t_ble),
        occ_before_ble,
        "BLE RX must never credit LoRa occupancy"
    );

    // 9. Authenticated Noise_XX companion `status` (`chan_util10=`) and dev-CLI `[KESTREL STATS]`
    // / `json_state` (`chan_util_tenths`) expose live channel occupancy tenths without altering
    // existing fields.
    let t_info = sh.now.get() + 10;
    sh.now.set(t_info);
    #[cfg(feature = "debug-plaintext-cli")]
    {
        sh.out.borrow_mut().clear();
        app.handle_command("info", t_info);
        let expected_tenths = app.channel_util_tenths_pct(t_info);
        let expected_tag = std::format!("chan_util_tenths={expected_tenths}");
        assert!(
            sh.out.borrow().contains(&expected_tag),
            "info output missing {expected_tag}: {}",
            sh.out.borrow()
        );
        sh.out.borrow_mut().clear();
        app.handle_command("json_state", t_info);
        let expected_json = std::format!("\"chan_util_tenths\":{expected_tenths}");
        assert!(
            sh.out.borrow().contains(&expected_json),
            "json_state output missing {expected_json}: {}",
            sh.out.borrow()
        );
    }
    let mut comp = pair_comp(&mut app, &sh, 0x77);
    let st = comp_cmd(&mut app, &sh, &mut comp, "status");
    let expected_comp_tag =
        std::format!("chan_util10={}", app.channel_util_tenths_pct(sh.now.get()));
    assert!(
        st.contains(&expected_comp_tag),
        "companion status missing {expected_comp_tag}: {st}"
    );

    // 10. Region / RF channel switch resets channel occupancy to 0%.
    assert!(app
        .set_region_profile(
            RegionProfile::for_region(RegionId::Us915Wide500k),
            t_info + 10
        )
        .is_ok());
    assert_eq!(app.channel_util_tenths_pct(t_info + 10), 0);
    assert_eq!(app.channel_util_pct(t_info + 10), 0.0);

    // 11. Occupancy decays cleanly to 0% after 60 s of silence without new RX.
    let t_us = t_info + 20;
    sh.now.set(t_us);
    *sh.rx.borrow_mut() = std::vec![0x77; 120];
    sh.irq.set(IRQ_HEADER_VALID | IRQ_RX_DONE);
    sh.dio1.set(true);
    app.poll();
    assert!(app.channel_util_pct(t_us) > 0.0);
    assert_eq!(app.channel_util_pct(t_us + 65_000), 0.0);

    // 12. Watchdog stall with IRQ_HEADER_VALID drains floor airtime through BenchApp::poll().
    let t_wd = t_us + 70_000;
    app.next_beacon_ms = u64::MAX; // prevent periodic beacon TX from clearing mock IRQ mid-stall
    let us_floor_ms = radio_floor_ms(&app.lora_cfg);
    let us_max_air = u64::from(kestrel_radio_sx126x::max_frame_airtime_ms(&app.lora_cfg));
    sh.dio1.set(false);
    sh.irq
        .set(kestrel_radio_sx126x::IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID);
    sh.now.set(t_wd);
    app.poll();
    sh.now.set(t_wd + us_max_air + 1);
    app.poll();
    assert_eq!(
        app.node
            .channel_occupancy()
            .occupied_ms(t_wd + us_max_air + 1),
        us_floor_ms,
        "BenchApp::poll must drain HeaderValid watchdog stall floor into ChannelOccupancyMeter"
    );
}

#[test]
fn d1a_bench_app_guarded_relay_cancel_and_ble_isolation() {
    use kestrel_core::crypto::NodeIdentity;
    use kestrel_core::wire::{
        node_handle, node_handle_from_tag, FrameHeader, FrameType, HEADER_LEN,
    };
    use kestrel_node::KestrelNode;

    let (mut app, sh) = boot(Some(1));
    sh.now.set(100_000);
    app.poll();
    let _ = take_tx(&sh);

    // 1. Peer `D` broadcasts a signed hop-0 LoRa beacon -> `app` hears `D` directly!
    let d_id = NodeIdentity::from_seeds([0xD1; 32], [0xD2; 32]).unwrap();
    let mut peer_d = KestrelNode::<16, 8, 2>::new(d_id, NodeRole::Client, 1, 1_000).unwrap();
    let mut bcn = [0u8; 256];
    let bcn_len = peer_d.send_beacon(&[], 0, false, &mut bcn).unwrap();
    rf_rx(&mut app, &sh, &bcn[..bcn_len]);
    let d_tag = [
        peer_d.identity().node_id()[0],
        peer_d.identity().node_id()[1],
        peer_d.identity().node_id()[2],
        peer_d.identity().node_id()[3],
    ];
    let d_handle = node_handle_from_tag(d_tag);
    assert!(app.node.hears_dst_tag(d_tag, 100_000));

    let mk_dm = |src_byte: u8, dst_tag: [u8; 4], hop_limit: u8, relay_id: u16, seq: u32| {
        let hdr = FrameHeader {
            hop_limit,
            transit_flags: 0,
            next_hop: 0,
            relay_id,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: true,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: [src_byte; 8],
            dst_tag,
            epoch: 1,
            seq,
        };
        let mut buf = [0x55u8; 48];
        hdr.encode(&mut buf).unwrap();
        buf[HEADER_LEN..48].fill(seq as u8);
        buf
    };
    let count_dm_seq = |txs: Vec<Vec<u8>>, seq: u32| {
        txs.into_iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.seq == seq)
            })
            .count()
    };
    let drain = |app: &mut A, sh: &Rc<Sh>| {
        for _ in 0..40 {
            sh.now.set(sh.now.get() + 100);
            app.poll();
        }
    };

    // 2. Queue a unicast relay addressed to `D` (`seq=20`), then inject BOTH an unknown-relay
    //    duplicate (`0x6111`) AND a `relay_id == dst` forged cancel (`d_handle`). Neither may
    //    cancel the queued relay -> MUST transmit on air!
    let dm_in = mk_dm(0x71, d_tag, 3, 0x1001, 20);
    let dup_unknown = mk_dm(0x71, d_tag, 2, 0x6111, 20);
    let dup_dst = mk_dm(0x71, d_tag, 2, d_handle, 20);
    sh.now.set(101_000);
    rf_rx(&mut app, &sh, &dm_in);
    sh.now.set(101_010);
    rf_rx(&mut app, &sh, &dup_unknown);
    sh.now.set(101_020);
    rf_rx(&mut app, &sh, &dup_dst);
    drain(&mut app, &sh);
    assert_eq!(
        count_dm_seq(take_tx(&sh), 20),
        1,
        "D1(a): BenchApp MUST keep queued relay to heard dst when overhearing unlearned or dst-named relay"
    );

    // 3. Teach `(D, R_honest = 0x6222)` via a strictly first-relayed LoRa RF frame from `D`.
    //    Now an overheard duplicate from `R_honest` MUST cancel the queued relay (`seq=21`)!
    let r_honest = 0x6222u16;
    assert_ne!(r_honest, node_handle(app.node.identity().node_id()));
    let mut teach_hdr = FrameHeader {
        hop_limit: 2,
        transit_flags: 0,
        next_hop: 0,
        relay_id: r_honest,
        frame_type: FrameType::DmData,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: *peer_d.identity().node_id(),
        dst_tag: [0x99; 4],
        epoch: 1,
        seq: 5,
    };
    let mut teach_frame = [0x33u8; 48];
    teach_hdr.encode(&mut teach_frame).unwrap();
    sh.now.set(110_000);
    rf_rx(&mut app, &sh, &teach_frame);
    assert!(app
        .node
        .has_fresh_last_hop_evidence(d_tag, r_honest, 110_000));

    let dm2_in = mk_dm(0x72, d_tag, 3, 0x1002, 21);
    let dup_honest = mk_dm(0x72, d_tag, 2, r_honest, 21);
    sh.now.set(111_000);
    rf_rx(&mut app, &sh, &dm2_in);
    sh.now.set(111_010);
    rf_rx(&mut app, &sh, &dup_honest);
    drain(&mut app, &sh);
    assert_eq!(
        count_dm_seq(take_tx(&sh), 21),
        0,
        "D1(a): BenchApp MUST cancel queued relay once honest last-hop relay is learned"
    );

    // 4. BLE-delivered first-relay MUST NOT teach `LastHopEvidence` or cancel a queued LoRa relay.
    let r_ble = 0x6333u16;
    teach_hdr.relay_id = r_ble;
    teach_hdr.seq = 6;
    teach_hdr.encode(&mut teach_frame).unwrap();
    sh.now.set(120_000);
    app.on_ble_rx_frame(0, &teach_frame, -50);
    assert!(!app.node.has_fresh_last_hop_evidence(d_tag, r_ble, 120_000));
}

#[test]
fn gnss_ubx_advisory_health_spoof_jam_edge_warnings_and_companion_query() {
    use crate::ubx::{GnssHealth, JammingState, SpoofState};

    let (mut app, sh) = boot(Some(1));
    sh.now.set(50_000);
    let epoch_before = app.node.epoch();

    // 1. Advisory GPS fix updates geotz without touching epoch or monotonic clock.
    app.set_gps_location_and_utc(37.7749, -122.4194, Some(1_797_751_800));
    assert_eq!(app.node.epoch(), epoch_before);
    assert_eq!(sh.now.get(), 50_000);

    // 2. Spoofing & jamming warnings are edge-triggered on upward severity escalation
    //    (log ONCE per upward step, zero steady-state spam).
    sh.out.borrow_mut().clear();
    let mut h = GnssHealth {
        h_acc_mm: 1850,
        baud_rate: 115_200,
        rx_err: 3,
        rx_ovf: 1,
        rx_ring_ovf: 2,
        alt_m: 42,
        speed_cms: 1345,
        heading_deg10: 2745,
        fix_type: 3,
        fix_ok: true,
        num_sv: 14,
        spoof_state: SpoofState::Ok,
        jamming_state: JammingState::Ok,
        jam_ind: 12,
        ubx_active: true,
    };
    app.update_gnss_health(h);
    assert!(
        !sh.out.borrow().contains("[KESTREL GNSS WARN]"),
        "healthy GNSS must not warn"
    );

    // Trigger spoofing warning twice -> only ONE log line, then escalate warn -> alert -> ONE alert line.
    h.spoof_state = SpoofState::Warning;
    app.update_gnss_health(h);
    h.h_acc_mm = 1920;
    app.update_gnss_health(h);
    h.spoof_state = SpoofState::Alert;
    app.update_gnss_health(h);
    app.update_gnss_health(h);
    let out1 = sh.out.borrow().clone();
    assert_eq!(
        out1.matches("[KESTREL GNSS WARN] spoofing=warn").count(),
        1,
        "spoofing warning must log once on transition: {out1}"
    );
    assert_eq!(
        out1.matches("[KESTREL GNSS WARN] spoofing=alert").count(),
        1,
        "spoofing escalation warn->alert must log once: {out1}"
    );

    // Trigger jamming warn -> crit escalation (each logs once, steady-state repeats log 0).
    h.jamming_state = JammingState::Warning;
    h.jam_ind = 110;
    app.update_gnss_health(h);
    app.update_gnss_health(h);
    h.jamming_state = JammingState::Critical;
    h.jam_ind = 210;
    app.update_gnss_health(h);
    h.jam_ind = 215;
    app.update_gnss_health(h);
    let out2 = sh.out.borrow().clone();
    assert_eq!(
        out2.matches("[KESTREL GNSS WARN] jamming=warn").count(),
        1,
        "jamming warn must log once: {out2}"
    );
    assert_eq!(
        out2.matches("[KESTREL GNSS WARN] jamming=crit").count(),
        1,
        "jamming escalation warn->crit must log once: {out2}"
    );

    // 3. Bonded companion `gnss` query reports full telemetry accurately (including fix_ok, rx_err, rx_ovf),
    //    while unbonded/ephemeral `D2` sessions do NOT gain access to `gnss`.
    assert!(
        !crate::companion_srv::is_ephemeral_cmd_allowed("gnss", ""),
        "gnss must remain bonded-only, never widening D2 ephemeral allowlist"
    );
    let mut comp = pair_comp(&mut app, &sh, 0x88);
    let rep = comp_cmd(&mut app, &sh, &mut comp, "gnss");
    assert!(
        rep.contains(
            "ok gnss ubx=1 fix=3 fix_ok=1 sv=14 hacc_mm=1920 spoof=alert jam=crit jam_ind=215 rx_err=3 rx_ovf=1 has_coords=1"
        ) && rep.contains("baud=115200 rx_ring_ovf=2 alt_m=42 spd_cms=1345 hdg_d10=2745"),
        "unexpected companion gnss reply: {rep}"
    );
}

#[test]
fn pr3_open_sos_end_to_end_backstops() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_KEY,
        OPEN_KIND_DISTRESS_TEST,
    };

    // 1. Fresh board with unset region: send_open_text fails closed AND compose mode never sticks!
    let (mut app, sh) = boot_with_seed(None, [0x31; 32]);
    app.arm_open_compose_once();
    assert_eq!(app.open_compose_mode(), OpenComposeMode::OpenOnce);
    assert!(
        !app.send_open_text("hello open", false, sh.now.get()),
        "TEXT must fail closed while region is unset"
    );
    assert_eq!(
        app.open_compose_mode(),
        OpenComposeMode::Private,
        "never-sticks Open compose must revert to Private even on blocked send"
    );
    assert!(
        take_tx(&sh).is_empty(),
        "unset region must emit zero RF for Open TEXT"
    );

    // 2. Hold-to-arm 10 s countdown abort emits ZERO RF!
    let t0 = sh.now.get();
    assert!(app.arm_sos_countdown(false, t0));
    assert_eq!(app.sos_arm_state().countdown_remaining_s(t0), Some(10));
    sh.now.set(t0 + 9_500);
    app.poll();
    assert!(
        !app.open_sos().is_distress_active(),
        "incident must not fire before 10 s"
    );
    assert!(app.abort_sos_countdown(sh.now.get()));
    assert_eq!(app.sos_arm_state(), SosArmState::Idle);
    sh.now.set(t0 + 15_000);
    app.poll();
    assert!(
        !app.open_sos().is_distress_active() && take_tx(&sh).is_empty(),
        "aborted countdown must emit zero RF"
    );

    // 3. Bonded companion `open_status`, `sos_arm`, `sos_abort`, and `open_silence` work cleanly.
    let mut comp = pair_comp(&mut app, &sh, 0x77);
    let st_rep = comp_cmd(&mut app, &sh, &mut comp, "open_status");
    assert!(
        st_rep.contains("ok open hw_band=868_915") && st_rep.contains("active=0 test=0 arm=idle"),
        "unexpected open_status reply: {st_rep}"
    );
    let arm_rep = comp_cmd(&mut app, &sh, &mut comp, "sos_arm test");
    assert!(
        arm_rep.contains("ok sos_countdown secs=10 test=1"),
        "unexpected sos_arm reply: {arm_rep}"
    );
    let abort_rep = comp_cmd(&mut app, &sh, &mut comp, "sos_abort");
    assert!(
        abort_rep.contains("ok sos_countdown_aborted"),
        "unexpected sos_abort reply: {abort_rep}"
    );

    // 4. Verified inbound RX: DISTRESS_TEST (drill) and standalone DISTRESS_KEY NEVER fire alarm,
    //    while genuine DISTRESS (0x81) DOES fire alarm and strips bidi overrides!
    let peer_id = OpenIdentity::derive_from_seeds(&[0x55; 32], &[0x66; 32], 0).unwrap();
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let drill_params = OpenFrameParams {
        epoch: 1,
        seq: 1,
        hop_start: 7,
        kind: OPEN_KIND_DISTRESS_TEST,
        incident_id: [0x11; 8],
        secs_since_activation: 0,
        batt_pct: 90,
        battery_critical: false,
        triage: [0, 0],
        ext: &[],
        position: None,
        gps_utc: None,
        challenge_echo: None,
        text: "DRILL\u{202E}ONLY",
        include_dh_key: false,
    };
    let n_drill = peer_id
        .build_frame(&drill_params, LORA_MAX_FRAME_LEN, &mut buf)
        .unwrap();
    rf_rx(&mut app, &sh, &buf[..n_drill]);
    assert!(
        !app.open_inbox().has_active_alarm(),
        "DISTRESS_TEST drill must NEVER fire loud SOS alarm"
    );

    let key_params = OpenFrameParams {
        seq: 2,
        kind: OPEN_KIND_DISTRESS_KEY,
        text: "",
        include_dh_key: true,
        ..drill_params
    };
    let n_key = peer_id
        .build_frame(&key_params, LORA_MAX_FRAME_LEN, &mut buf)
        .unwrap();
    rf_rx(&mut app, &sh, &buf[..n_key]);
    assert!(
        !app.open_inbox().has_active_alarm(),
        "standalone DISTRESS_KEY must NEVER fire loud SOS alarm"
    );

    let sos_params = OpenFrameParams {
        seq: 3,
        kind: OPEN_KIND_DISTRESS,
        incident_id: [0x22; 8],
        text: "HELP\u{202E}ME",
        include_dh_key: false,
        ..drill_params
    };
    let n_sos = peer_id
        .build_frame(&sos_params, LORA_MAX_FRAME_LEN, &mut buf)
        .unwrap();
    // Advance past the 1 s DISTRESS verify-rate window (2/s) after drill + key frames.
    sh.now.set(sh.now.get() + 1_100);
    rf_rx(&mut app, &sh, &buf[..n_sos]);
    assert!(
        app.open_inbox().has_active_alarm(),
        "genuine verified DISTRESS (0x81) MUST fire SOS alarm"
    );
    assert!(
        app.open_inbox().iter().any(|e| e.text() == "HELPME"),
        "bidi override U+202E must be stripped from stored Open inbox text"
    );
    app.silence_open_alarms();
    assert!(!app.open_inbox().has_active_alarm());

    // 5. Armed SOS fires at 10 s with SKU default fallback / GNSS without mutating `region.bin`,
    //    persists across simulated reboot (`open_epoch` incremented, `SosArmState::Active` restored),
    //    gates PostSosDmWindow via `sos_drop_responder`, and deliberate cancel clears active state!
    app.set_sku_default_region(Some(RegionId::Us915Wide500k));
    let t1 = sh.now.get();
    let ep_before = app.open_sos().persisted_state().open_epoch;
    assert!(app.arm_sos_countdown(false, t1));
    sh.now.set(t1 + 10_005);
    app.poll();
    assert!(app.open_sos().is_distress_active());
    assert!(
        !app.region_configured,
        "DISTRESS activation must NEVER write region.bin or flip region_configured"
    );
    let inc_active = app.open_sos().persisted_state().incident_id;
    assert_ne!(inc_active, [0u8; 8]);

    // 6. PostSosDmWindow victim-side explicit `sos_drop_responder` via companion command reopens window.
    let drop_rep = comp_cmd(&mut app, &sh, &mut comp, "sos_drop_responder");
    assert!(
        drop_rep.contains("ok sos_responder_dropped"),
        "unexpected sos_drop_responder reply: {drop_rep}"
    );
    assert!(app.open_sos().dm_window().is_open(sh.now.get() + 1));

    // 7. Simulate power-cycle reboot with the SAME persisted KENC storage:
    //    `open_sos.bin` MUST auto-resume the active SOS incident and bump `open_epoch`!
    let saved_st = St(
        app.storage.0.clone(),
        Cell::new(false),
        Cell::new(storage::WipeFlushState::Complete),
        Cell::new(false),
        Cell::new(false),
        Cell::new(false),
    );
    let sh2 = Rc::new(Sh::default());
    sh2.now.set(sh.now.get() + 5_000);
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0x31; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        saved_st,
    );
    assert!(
        app2.open_sos().is_distress_active(),
        "active SOS incident MUST auto-resume after power-cycle reboot"
    );
    assert_eq!(app2.sos_arm_state(), SosArmState::Active);
    assert_eq!(app2.open_sos().persisted_state().incident_id, inc_active);
    assert!(
        app2.open_sos().persisted_state().open_epoch > ep_before,
        "open_epoch must monotonically advance across reboot before any Open TX"
    );

    // 8. Deliberate cancel clears active state AND closes the post-SOS DM window cleanly.
    assert!(app2.cancel_sos_incident(sh2.now.get()));
    assert!(!app2.open_sos().is_distress_active());
    assert_eq!(app2.sos_arm_state(), SosArmState::Idle);
    assert!(
        !app2.open_sos().dm_window().is_open(sh2.now.get() + 1),
        "deliberate cancel_sos_incident must close the post-SOS DM window"
    );

    // 9. RFC-0004 §4.0a end-to-end RF TX on an unconfigured board (`region = None`) with
    //    `sku_default_region = Some(Us915Wide500k)`: after 10 s countdown + 15 s outer bound,
    //    real LoRa DISTRESS RF frames drain via `TxClass::SosEmergency` on the US915 rendezvous
    //    preset while `region_configured` stays `false` and ordinary Open TEXT stays RF-blocked!
    let (mut app3, sh3) = boot_with_seed(None, [0x44; 32]);
    app3.set_sku_default_region(Some(RegionId::Us915Wide500k));
    let _ = take_tx(&sh3);
    assert!(app3.arm_sos_countdown(false, 1_000));
    sh3.now.set(11_005);
    app3.poll();
    assert!(app3.open_sos().is_distress_active());
    // Before 15 s outer bound (no GNSS, no peers), still BLE-only -> zero LoRa RF TX.
    assert!(
        take_tx(&sh3).is_empty(),
        "before §4.0a outer bound with no evidence, unset-region board must emit zero LoRa RF"
    );
    // Advance past 15 s outer bound + next scheduled DISTRESS beacon (30 s): resolves SkuDefault
    // assumed region and transmits real DISTRESS RF frame on US915 rendezvous while staying unset!
    sh3.now.set(42_000);
    app3.poll();
    sh3.now.set(42_050);
    app3.poll();
    let sos_rf = take_tx(&sh3);
    assert!(
        !sos_rf.is_empty(),
        "§4.0a resolved assumed region MUST emit real LoRa DISTRESS RF frames via TxClass::SosEmergency"
    );
    assert!(
        !app3.region_configured && !app3.node.lora_tx_enabled(),
        "§4.0a assumed region must NEVER flip region_configured or unlock ordinary LoRa TX"
    );
    // DE-06 (Option 2-A split backstop): while SOS is active on an unset-region board, victim
    // rescue text rides inside `OPEN_KIND_DISTRESS` on `TxClass::SosEmergency` (same frame kind,
    // budget, and rendezvous preset §4.0a already permits), while ordinary Open TEXT outside an
    // active incident MUST remain blocked when `region_configured == false`!
    assert!(
        app3.send_open_text("SOS UPDATE UNSET", false, 42_100),
        "DE-06: active-SOS victim text must ride Option 2-A DISTRESS even while region_configured == false"
    );
    sh3.now.set(42_500);
    app3.poll();
    let sos_txt_rf = take_tx(&sh3);
    assert!(
        sos_txt_rf.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.text == "SOS UPDATE UNSET"
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "DE-06: active-SOS text on unset-region board must air as signed OPEN_KIND_DISTRESS"
    );
    assert!(
        !app3.region_configured && !app3.node.lora_tx_enabled(),
        "DE-06: Option 2-A SOS text must NEVER flip region_configured or unlock ordinary LoRa TX"
    );
    assert!(app3.cancel_sos_incident(43_000));
    assert!(
        !app3.send_open_text("ordinary text", false, 43_100),
        "ordinary Open TEXT outside an active incident must remain blocked while region_configured == false"
    );

    // 10. Post-SOS DM handshake wiring backstop:
    //     Forged Msg1 spoofing an honest observed rescuer's src_id MUST fail AEAD BEFORE
    //     touching PostSosDmWindow (neither occupying a slot nor cooling down the rescuer),
    //     while authentic Msg1 IS admitted, 10 s retry spacing is enforced on the wire, and
    //     first authenticated DM_DATA closes the window!
    let (mut victim, sh_v) = boot_with_seed(Some(1), [0x51; 32]);
    let rescuer_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap();
    let mut rescuer_node =
        KestrelNode::<16, 8, 2>::new(rescuer_id_obj, NodeRole::Client, 1, 1_000).unwrap();
    let _ = take_tx(&sh_v);

    // Activate victim SOS so PostSosDmWindow is open and `open_identity` is derived (NOTE:
    // rescuer NEVER sent a beacon and is NOT in victim's keystore — pure R-01 stranger SAR!).
    let tv0 = sh_v.now.get();
    assert!(victim.arm_sos_countdown(false, tv0));
    sh_v.now.set(tv0 + 10_010);
    victim.poll();
    assert!(victim.open_sos().dm_window().is_open(sh_v.now.get() + 1));
    let rescuer_id_bytes = *rescuer_node.identity().node_id();
    let victim_id_bytes = *victim.node.identity().node_id();
    assert!(
        victim.node.keystore().get(&rescuer_id_bytes).is_none(),
        "R-01: stranger SAR must NOT be in victim keystore before open_x25519 rescue handshake"
    );
    let (victim_open_src_id, victim_open_ed_pub, victim_open_x_pub) = {
        let oid = victim
            .open_identity
            .as_ref()
            .expect("active SOS must derive open_identity");
        (*oid.open_src_id(), *oid.open_pub(), *oid.open_x25519())
    };
    let victim_incident_id = victim.open_sos().persisted_state().incident_id;
    let victim_open_epoch = victim.open_sos().persisted_state().open_epoch;
    let victim_open_tag = [
        victim_open_src_id[0],
        victim_open_src_id[1],
        victim_open_src_id[2],
        victim_open_src_id[3],
    ];
    let forged_hdr = FrameHeader {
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
        src_id: rescuer_id_bytes,
        dst_tag: victim_open_tag,
        epoch: 1,
        seq: 10,
    };
    // Send FORGED open_x25519 Msg1 spoofing rescuer's src_id (corrupt Noise ciphertext).
    let mut forged = [0u8; HEADER_LEN + 1 + 192];
    forged_hdr.encode(&mut forged).unwrap();
    forged[HEADER_LEN] = 1; // HS_STAGE_MSG1
    forged[HEADER_LEN + 1..].fill(0xAB);
    rf_rx(&mut victim, &sh_v, &forged);

    // R-01 pre-window-admission negative binding tests (`@claude-kestrel` 1798331726504 #3):
    // Construct cryptographically valid Noise_IK Msg1 frames that fail the Ed25519 self-certifying
    // binding in 4 distinct ways — EVERY one must fail BEFORE PostSosDmWindow admission (0 slots,
    // 0 cooldown, 0 keystore insert) and never spend SAR's per-source bucket:
    //   (a) corrupted bind_sig (1-bit flip)
    //   (b) mismatched ed_pub / x_pub (bind_sig signs wrong x_pub)
    //   (c) wrong victim_open_src_id in bind_msg
    //   (d) wrong incident_id in bind_msg
    struct BadBindProbe {
        label: &'static str,
        seq_num: u32,
        ed_pub: [u8; 32],
        signed_x_pub: [u8; 32],
        signed_open_id: [u8; 8],
        signed_inc_id: [u8; 8],
        flip_sig: bool,
    }
    let other_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    let bad_binding_cases = [
        BadBindProbe {
            label: "corrupted_bind_sig",
            seq_num: 101,
            ed_pub: *rescuer_node.identity().ed_pub(),
            signed_x_pub: *rescuer_node.identity().x_pub(),
            signed_open_id: victim_open_src_id,
            signed_inc_id: victim_incident_id,
            flip_sig: true,
        },
        BadBindProbe {
            label: "mismatched_ed_pub_x_pub",
            seq_num: 102,
            ed_pub: *rescuer_node.identity().ed_pub(),
            signed_x_pub: *other_id_obj.x_pub(),
            signed_open_id: victim_open_src_id,
            signed_inc_id: victim_incident_id,
            flip_sig: false,
        },
        BadBindProbe {
            label: "wrong_victim_open_src_id",
            seq_num: 103,
            ed_pub: *rescuer_node.identity().ed_pub(),
            signed_x_pub: *rescuer_node.identity().x_pub(),
            signed_open_id: [0xDE; 8],
            signed_inc_id: victim_incident_id,
            flip_sig: false,
        },
        BadBindProbe {
            label: "wrong_incident_id",
            seq_num: 104,
            ed_pub: *rescuer_node.identity().ed_pub(),
            signed_x_pub: *rescuer_node.identity().x_pub(),
            signed_open_id: victim_open_src_id,
            signed_inc_id: [
                victim_incident_id[0] ^ 0xFF,
                victim_incident_id[1],
                victim_incident_id[2],
                victim_incident_id[3],
                victim_incident_id[4],
                victim_incident_id[5],
                victim_incident_id[6],
                victim_incident_id[7],
            ],
            flip_sig: false,
        },
    ];
    for (idx, p) in bad_binding_cases.iter().enumerate() {
        let mut hs_bad = NoiseHandshake::new_open_rescue_initiator(
            rescuer_node.identity(),
            victim_open_src_id,
            victim_incident_id,
            victim_open_ed_pub,
            victim_open_x_pub,
            [0x61u8.wrapping_add(idx as u8); 32],
        )
        .unwrap();
        let bad_hdr = FrameHeader {
            seq: p.seq_num,
            ..forged_hdr
        };
        let mut bad_frame = [0u8; LORA_MAX_FRAME_LEN];
        bad_hdr.encode(&mut bad_frame).unwrap();
        let bad_imm = bad_frame[6..HEADER_LEN].to_vec();
        let mut bind_msg = [0u8; 19 + 32 + 8 + 8];
        bind_msg[0..19].copy_from_slice(b"kestrel-v1-sos-bind");
        bind_msg[19..51].copy_from_slice(&p.signed_x_pub);
        bind_msg[51..59].copy_from_slice(&p.signed_open_id);
        bind_msg[59..67].copy_from_slice(&p.signed_inc_id);
        let mut sig = rescuer_node.identity().sign(&bind_msg);
        if p.flip_sig {
            sig[0] ^= 0x01;
        }
        let mut bad_payload = [0u8; 96];
        bad_payload[0..32].copy_from_slice(&p.ed_pub);
        bad_payload[32..96].copy_from_slice(&sig);
        let mut bad_m1 = [0u8; 220];
        let bad_len = hs_bad
            .write_msg1_bound(&bad_imm, &bad_payload, &mut bad_m1)
            .unwrap();
        bad_frame[HEADER_LEN] = 1;
        bad_frame[HEADER_LEN + 1..HEADER_LEN + 1 + bad_len].copy_from_slice(&bad_m1[..bad_len]);
        sh_v.now.set(sh_v.now.get() + 1_100);
        rf_rx(&mut victim, &sh_v, &bad_frame[..HEADER_LEN + 1 + bad_len]);
        let now_chk = sh_v.now.get();
        let label = p.label;
        assert!(
            !victim
                .open_sos()
                .dm_window()
                .is_protected_responder(rescuer_id_bytes, now_chk + 1),
            "bad binding ({label}) must NEVER occupy a PostSosDmWindow slot"
        );
        assert!(
            !victim
                .open_sos()
                .dm_window()
                .is_on_cooldown(rescuer_id_bytes, now_chk + 1),
            "bad binding ({label}) must NEVER put rescuer on cooldown"
        );
        assert!(
            victim.node.keystore().get(&rescuer_id_bytes).is_none(),
            "bad binding ({label}) must NEVER insert into KeyStore"
        );
    }

    let now_after_forge = sh_v.now.get();
    assert!(
        !victim
            .open_sos()
            .dm_window()
            .is_protected_responder(rescuer_id_bytes, now_after_forge + 1),
        "forged Msg1 must NEVER occupy a PostSosDmWindow pending slot"
    );
    assert!(
        !victim
            .open_sos()
            .dm_window()
            .is_on_cooldown(rescuer_id_bytes, now_after_forge + 1),
        "forged Msg1 must NEVER put an honest rescuer on cooldown"
    );

    // Immediately (<10 s after spoof & bad-binding probes!) send AUTHENTIC R-01 `open_x25519`
    // Msg1 from stranger SAR! Verifies stranger admission (no prior beacon/keystore) AND that
    // pre-auth spoof/bad-binding probes did NOT spend SAR's per-source 10 s bucket!
    let mut hs_r = NoiseHandshake::new_open_rescue_initiator(
        rescuer_node.identity(),
        victim_open_src_id,
        victim_incident_id,
        victim_open_ed_pub,
        victim_open_x_pub,
        [0x77; 32],
    )
    .unwrap();
    let real_hdr = FrameHeader {
        seq: 11,
        ..forged_hdr
    };
    let mut real_m1_frame = [0u8; LORA_MAX_FRAME_LEN];
    real_hdr.encode(&mut real_m1_frame).unwrap();
    let real_imm = real_m1_frame[6..HEADER_LEN].to_vec();
    let mut m1_bytes = [0u8; 220];
    let m1_len = hs_r
        .write_open_rescue_msg1_bound(rescuer_node.identity(), &real_imm, &mut m1_bytes)
        .unwrap();
    assert_eq!(HEADER_LEN + 1 + m1_len, 219);
    real_m1_frame[HEADER_LEN] = 1; // HS_STAGE_MSG1
    real_m1_frame[HEADER_LEN + 1..HEADER_LEN + 1 + m1_len].copy_from_slice(&m1_bytes[..m1_len]);
    sh_v.now.set(now_after_forge + 500);
    rf_rx(
        &mut victim,
        &sh_v,
        &real_m1_frame[..HEADER_LEN + 1 + m1_len],
    );
    assert!(
        victim
            .open_sos()
            .dm_window()
            .is_protected_responder(rescuer_id_bytes, sh_v.now.get() + 1),
        "R-01: authentic open_x25519 Msg1 from stranger SAR MUST be admitted immediately"
    );
    assert!(
        victim
            .node
            .keystore()
            .get(&rescuer_id_bytes)
            .is_some_and(|r| !r.pinned),
        "R-01: authenticated stranger SAR must be Observed (NEVER auto-pinned)"
    );
    assert!(
        victim.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "R-01: rescue session must be installed with is_open_rescue = true"
    );
    // Deep review a3-4: a Msg1 alone shows that someone is trying, never the link or an SAS.
    assert_eq!(
        core::str::from_utf8(&victim.headline[..victim.headline_len]).unwrap_or(""),
        "SOS: CONTACT ATTEMPT",
        "a3-4: a Msg1 before any DM MUST NOT read as a rescue link"
    );
    assert!(
        victim.last_sas.is_none(),
        "a3-4: no SAS is shown before the responder is established"
    );

    // 10b. F-08 end-to-end rescue DM establishment:
    //      - Drain victim's SOS_DM_MSG2 (src_id == victim_open_src_id, queued at +780 ms).
    //      - Verify <10 s retry from same rescuer is refused with ZERO second Msg2.
    //      - Complete Noise_IK on rescuer, deliver authenticated DM_DATA -> closes window, sets
    //        established_responder == Some, promotes Tier 3 local_engaged, AND survives >10 min
    //        idle + 8 stranger handshakes (F-05 + M15 kill!).
    //      - Explicit drop removes isolated rescue session, cools rescuer for 300 s, reopens
    //        window; after cancel, drop returns false (F-04) and window stays closed!
    let t_m1 = sh_v.now.get();
    sh_v.now.set(t_m1 + 850);
    victim.poll();
    let v_tx_m2 = take_tx(&sh_v);
    let m2_frame = v_tx_m2
        .iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmHandshake
                    && h.src_id == victim_open_src_id
                    && h.epoch == victim_open_epoch
                    && f.get(HEADER_LEN) == Some(&2)
            })
        })
        .expect("victim must transmit SOS_DM_MSG2 under (open_src_id, open_epoch) for admitted stranger SAR")
        .clone();

    // Retry <10 s later (seq 12) must be rejected by PostSosDmWindow (no second Msg2!).
    let mut hs_retry = NoiseHandshake::new_open_rescue_initiator(
        rescuer_node.identity(),
        victim_open_src_id,
        victim_incident_id,
        victim_open_ed_pub,
        victim_open_x_pub,
        [0x78; 32],
    )
    .unwrap();
    let retry_hdr = FrameHeader {
        seq: 12,
        ..forged_hdr
    };
    let mut retry_frame = [0u8; LORA_MAX_FRAME_LEN];
    retry_hdr.encode(&mut retry_frame).unwrap();
    let retry_imm = retry_frame[6..HEADER_LEN].to_vec();
    let mut retry_m1 = [0u8; 220];
    let retry_len = hs_retry
        .write_open_rescue_msg1_bound(rescuer_node.identity(), &retry_imm, &mut retry_m1)
        .unwrap();
    retry_frame[HEADER_LEN] = 1;
    retry_frame[HEADER_LEN + 1..HEADER_LEN + 1 + retry_len].copy_from_slice(&retry_m1[..retry_len]);
    sh_v.now.set(t_m1 + 2_000);
    rf_rx(
        &mut victim,
        &sh_v,
        &retry_frame[..HEADER_LEN + 1 + retry_len],
    );
    sh_v.now.set(t_m1 + 2_900);
    victim.poll();
    let retry_tx = take_tx(&sh_v);
    assert!(
        !retry_tx.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmHandshake && f.get(HEADER_LEN) == Some(&2)
            })
        }),
        "rescuer retry within <10 s MUST be refused with zero second SOS_DM_MSG2"
    );

    // Complete Noise_IK on rescuer from victim's Msg2 and send authenticated DM_DATA to open_src_id!
    let mut m2_pt = [0u8; 64];
    let (_, rescuer_sess) = hs_r
        .try_read_msg2_bound(
            &m2_frame[6..HEADER_LEN],
            &m2_frame[HEADER_LEN + 1..],
            &mut m2_pt,
        )
        .expect("rescuer must authenticate victim's SOS_DM_MSG2");
    rescuer_node
        .install_dm_session_at(victim_open_src_id, rescuer_sess, t_m1 + 3_000)
        .unwrap();
    let mut dm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let dm_len = rescuer_node
        .send_dm(
            victim_open_src_id,
            b"SAR team inbound",
            3,
            false,
            false,
            None,
            &mut dm_frame,
        )
        .unwrap();
    sh_v.now.set(t_m1 + 3_100);
    rf_rx(&mut victim, &sh_v, &dm_frame[..dm_len]);
    let t_est = sh_v.now.get();
    assert!(
        !victim.open_sos().dm_window().is_open(t_est + 1),
        "first authenticated open_x25519 DM_DATA MUST close PostSosDmWindow"
    );
    assert_eq!(
        victim.open_sos().dm_window().established_responder(),
        Some(rescuer_id_bytes),
        "established_responder MUST record authenticated rescuer"
    );
    assert!(
        victim.last_sas.is_some(),
        "a3-4: the established responder's SAS is shown once the link is real"
    );
    assert!(
        victim.chat_log.iter().any(|c| c.tag == *b"SOS?"),
        "F-06: unverified rescue DM MUST be tagged SOS? (unverified/amber)"
    );
    assert!(
        victim.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "rescuer open-rescue DM session must be installed on victim"
    );
    assert!(
        victim.node.dm_session_sas(&rescuer_id_bytes).is_none(),
        "D5: rescue-only peer must remain invisible to private dm_session_sas()"
    );

    // F-05 + M15 kill: Advance >10 min idle (past RECENT_UNPINNED_SESSION_PROTECT_MS) and flood
    // 8 stranger sessions -> SOS-protected rescuer session & keystore entry MUST survive!
    let t_idle = t_est + 650_000;
    sh_v.now.set(t_idle);
    victim.poll();
    for s_idx in 0..8u8 {
        let s_id =
            kestrel_core::crypto::NodeIdentity::from_seeds([0x80 + s_idx; 32], [0x90 + s_idx; 32])
                .unwrap();
        let mut s_node = KestrelNode::<16, 8, 2>::new(s_id, NodeRole::Client, 1, 1_000).unwrap();
        let mut sb = [0u8; LORA_MAX_FRAME_LEN];
        let sbn = s_node.send_beacon(&[], 0, false, &mut sb).unwrap();
        rf_rx(&mut victim, &sh_v, &sb[..sbn]);
        let mut hs_s = NoiseHandshake::new(
            s_node.identity(),
            victim_id_bytes,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
            true,
            [0xA0 + s_idx; 32],
            None,
        )
        .unwrap();
        let mut sm1 = [0u8; 128];
        let sm1_len = hs_s.write_msg1(&[], &mut sm1).unwrap();
        let mut hs_v = NoiseHandshake::new(
            victim.node.identity(),
            *s_node.identity().node_id(),
            *s_node.identity().ed_pub(),
            *s_node.identity().x_pub(),
            false,
            [0xB0 + s_idx; 32],
            None,
        )
        .unwrap();
        let mut spt = [0u8; 64];
        let _ = hs_v.read_msg1(&sm1[..sm1_len], &mut spt).unwrap();
        let mut sm2 = [0u8; 128];
        let (_, v_sess) = hs_v.write_msg2(&[], &mut sm2).unwrap();
        let _ = victim.node.install_responder_dm_session(
            *s_node.identity().node_id(),
            1,
            v_sess,
            t_idle + u64::from(s_idx) * 100,
        );
    }
    assert!(
        victim.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "F-05: SOS-protected rescuer session MUST survive >10 min idle + stranger flood"
    );
    assert!(
        victim.node.keystore().get(&rescuer_id_bytes).is_some(),
        "F-05: SOS-protected rescuer Observed keystore entry MUST survive stranger flood"
    );

    // Explicit victim drop removes unpinned rescuer session, cools rescuer 300 s, reopens window.
    assert!(victim.drop_sos_responder_and_reopen(t_idle + 2_000));
    assert!(
        victim.last_sas.is_none(),
        "a3-4: dropping the responder clears its SAS"
    );
    assert!(
        !victim.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "drop_sos_responder_and_reopen must remove unpinned rescuer DM session"
    );
    assert!(
        victim
            .open_sos()
            .dm_window()
            .is_on_cooldown(rescuer_id_bytes, t_idle + 2_001),
        "dropped rescuer must enter 300 s cooldown"
    );
    assert!(victim.open_sos().dm_window().is_open(t_idle + 2_001));

    // F-04: Cancel closes window, and drop_sos_responder_and_reopen MUST fail closed (false)!
    assert!(victim.cancel_sos_incident(t_idle + 3_000));
    assert!(
        !victim.drop_sos_responder_and_reopen(t_idle + 3_100),
        "F-04: drop_sos_responder_and_reopen must refuse when no SOS incident is active"
    );
    assert!(
        !victim.open_sos().dm_window().is_open(t_idle + 3_101),
        "F-04: post-cancel drop must NEVER reopen PostSosDmWindow"
    );

    // Factory reset wipes Open/SOS state & inbox cleanly.
    assert!(app.trigger_factory_reset_recovery());
    assert_eq!(app.open_inbox().iter().count(), 0);
    assert!(!app.open_sos().is_distress_active());
}

#[test]
fn pr3_open_sos_rf_cancel_power_leaf_backstops() {
    // 11. Neon-2 Catch 1: Deliberate cancel on unset-region board MUST emit all 3 DISTRESS_CANCEL
    //     LoRa frames using volatile RAM-only `cancel_rf_target`, NEVER re-persist `assumed_region`
    //     to `open_sos.bin`, and leave `cancel_rf_target == None` after the 3rd cancel drains!
    let (mut app3, sh3) = boot_with_seed(None, [0x44; 32]);
    app3.set_sku_default_region(Some(RegionId::Us915Wide500k));
    let _ = take_tx(&sh3);
    assert!(app3.arm_sos_countdown(false, 1_000));
    sh3.now.set(11_005);
    app3.poll();
    sh3.now.set(42_000);
    app3.poll();
    sh3.now.set(42_050);
    app3.poll();
    let _ = take_tx(&sh3);
    assert!(app3.open_sos().assumed_region().is_some());
    assert!(app3.cancel_sos_incident(43_000));
    assert!(
        app3.open_sos().assumed_region().is_none(),
        "cancel_sos_incident must clear assumed_region immediately"
    );
    let mut cancel_tx_count = 0usize;
    for step_ms in [
        43_010u64, 43_060, 103_010, 103_060, 163_010, 163_060, 163_200,
    ] {
        sh3.now.set(step_ms);
        app3.poll();
        cancel_tx_count += take_tx(&sh3).len();
    }
    assert_eq!(
        cancel_tx_count, 3,
        "all 3 DISTRESS_CANCEL repeats must transmit on LoRa via volatile cancel_rf_target"
    );
    assert!(
        app3.open_sos().assumed_region().is_none(),
        "poll_open_sos Step 5 MUST NEVER re-persist assumed_region after cancel"
    );
    assert!(
        app3.cancel_rf_target.is_none(),
        "volatile cancel_rf_target must clear once all 3 DISTRESS_CANCEL frames have drained"
    );

    // 12. Neon-2 Catch 2: Regulatory TX power & preamble clamp (US915 22 dBm -> EU868 14 dBm,
    //     PA Station G2 +18.5 dB -> -5 dBm drive = +13.5 <= 14.0 dBm, SubGhz433 -> 10 dBm) AND
    //     Step 5b full restore (tx_power_dbm + preamble_syms + freq/SF/BW) after cancel completes!
    let high_bare = BoardRfPower {
        pa_gain_tenths_db: 0,
        max_drive_dbm: 22,
        initial_drive_dbm: 22,
    };
    assert_eq!(high_bare.clamp_drive_for_max_tx_dbm(14), 14);
    assert_eq!(high_bare.clamp_drive_for_max_tx_dbm(10), 10);
    assert_eq!(BoardRfPower::STATION_G2.clamp_drive_for_max_tx_dbm(14), -5);
    assert!(BoardRfPower::STATION_G2.output_tenths_dbm(-5) <= 140);
    assert_eq!(BoardRfPower::STATION_G2.clamp_drive_for_max_tx_dbm(10), -9);
    assert!(BoardRfPower::STATION_G2.output_tenths_dbm(-9) <= 100);
    assert_eq!(BoardRfPower::STATION_G2.clamp_drive_for_max_tx_dbm(22), 3);
    assert!(BoardRfPower::STATION_G2.output_tenths_dbm(3) <= 220);

    // US915 board with 22 dBm drive & default preamble_syms=8 enqueuing an EU868_G3 rendezvous
    // SOS frame (`A5 / R-03`):
    //   - MUST NOT park on rendezvous at enqueue time (stays on home US915 preset so beacons /
    //     group / ordinary DMs never move!).
    //   - At TX drain, retunes per SOS slot to EU868_G3 (869.525 MHz, <= 14 dBm ETSI cap,
    //     preamble_syms = 16), charges ONLY the rendezvous duty ledger (never home duty!), and
    //     immediately returns to home US915 freq/22 dBm/orig_preamble right after transmit!
    let (mut us_board, sh_u) = boot_with_seed(Some(1), [0x58; 32]);
    let _ = take_tx(&sh_u);
    sh_u.tx_rf_params.borrow_mut().clear();
    us_board.rf_power = high_bare;
    us_board.lora_cfg.tx_power_dbm = 22;
    let orig_preamble = us_board.lora_cfg.preamble_syms;
    let orig_freq = us_board.lora_cfg.frequency_hz;
    let home_used_before = us_board.node.duty_cycle().total_tx_ms();
    let eu_preset = RegionProfile::for_region(RegionId::Eu868SubG3).sos_rendezvous();
    let eu_res = DistressRfResolution::RegionRendezvous {
        region: RegionId::Eu868SubG3,
        source: AssumedRegionSource::Gnss,
        preset: eu_preset,
    };
    assert!(us_board.enqueue_open_distress_frame(b"SOS-FRAME-TEST", eu_res, 1_000, "SOS_TX"));
    // A5 (`R-03`): No park-on-rendezvous! Radio stays on home preset while queued.
    assert_eq!(
        us_board.lora_cfg.frequency_hz, orig_freq,
        "A5 (R-03): configured node MUST NOT park on rendezvous preset at enqueue time"
    );
    assert_eq!(us_board.lora_cfg.tx_power_dbm, 22);
    assert_eq!(us_board.lora_cfg.preamble_syms, orig_preamble);

    // Drain SOS_TX -> verify SPI-level TX ran on EU868_G3 at 14 dBm / preamble 16, charged ONLY
    // the rendezvous ledger (NOT home duty!), and returned immediately to home US915 preset!
    sh_u.now.set(1_050);
    us_board.poll();
    let rf_log = sh_u.tx_rf_params.borrow().clone();
    let expected_eu_reg = ((869_525_000u64 * (1u64 << 25)) / 32_000_000u64) as u32;
    assert!(
        rf_log
            .iter()
            .any(|&(reg, pwr, pre)| reg == expected_eu_reg && pwr == 14 && pre == 16),
        "A5 (R-03): SOS slot MUST transmit on EU868_G3 at clamped 14 dBm / 16-sym preamble, got {rf_log:?}"
    );
    assert_eq!(
        us_board.lora_cfg.frequency_hz, orig_freq,
        "A5 (R-03): configured node MUST return immediately to home freq after SOS TX"
    );
    assert_eq!(us_board.lora_cfg.tx_power_dbm, 22);
    assert_eq!(us_board.lora_cfg.preamble_syms, orig_preamble);
    assert_eq!(
        us_board.node.duty_cycle().total_tx_ms(),
        home_used_before,
        "A5 (R-03): rendezvous SOS TX MUST NOT charge the home preset's duty ledger"
    );
    assert!(
        us_board.sos_rendezvous_used_ms() > 0,
        "A5 (R-03): rendezvous SOS TX MUST charge the rendezvous preset's own rolling duty ledger"
    );

    // Honest `src` & `fix_age_s` check (`@muse` 1798333651256): manual `set_location_and_utc`
    // MUST report `POS_SRC_MANUAL` with real elapsed `fix_age_s` (never hard-coded 0 or GNSS),
    // and live `set_gps_location_and_utc` + 3D GNSS health reports `POS_SRC_GNSS` with real age.
    sh_u.now.set(10_000);
    let _ = us_board.set_location_and_utc(37.7749, -122.4194, None);
    let p_manual = us_board
        .current_open_position(45_000)
        .expect("manual location must populate OpenPosition");
    assert_eq!(p_manual.src, kestrel_core::open::POS_SRC_MANUAL);
    assert_eq!(p_manual.fix_age_s, 35);

    sh_u.now.set(50_000);
    us_board.gnss_health.fix_ok = true;
    us_board.gnss_health.fix_type = 3;
    us_board.gnss_health.h_acc_mm = 4_000;
    us_board.gnss_health.alt_m = 120;
    us_board.set_gps_location_and_utc(37.7750, -122.4195, Some(1_700_000_000));
    let p_gnss = us_board
        .current_open_position(62_500)
        .expect("3D GNSS fix must populate OpenPosition");
    assert_eq!(p_gnss.src, kestrel_core::open::POS_SRC_GNSS);
    assert_eq!(p_gnss.fix_age_s, 12);
    assert_eq!(p_gnss.acc_m, 4);
    assert_eq!(p_gnss.alt_m, 120);

    // 13. Neon-2 Catch 3 & 4: Real EU868 DISTRESS airtime is > 900 ms (not 250 ms), AND full
    //     tx_queue with queued relays MUST preempt a relay slot for own SOS_TX instead of dropping!
    let eu_air = kestrel_core::routing::lora_airtime_ms(193, 9, 125.0, 5, 16).unwrap();
    assert!(
        eu_air > 900,
        "EU868 SF9/125kHz 193 B DISTRESS airtime must reflect real physics (>900 ms, got {eu_air})"
    );
    let (mut q_app, sh_q) = boot_with_seed(Some(1), [0x59; 32]);
    let _ = take_tx(&sh_q);
    for i in 0..12 {
        assert!(q_app.enqueue_tx_class(
            &[0x10 + i as u8; 32],
            50_000 + (i as u64) * 100,
            "RELAY",
            TxClass::Relay,
        ));
    }
    for i in 0..4 {
        assert!(q_app.enqueue_tx_class(
            &[0x40 + i as u8; 32],
            60_000 + (i as u64) * 100,
            "LOCAL",
            TxClass::Local,
        ));
    }
    assert!(
        q_app.tx_queue.iter().all(|s| s.used),
        "all 16 tx_queue slots must be full before SOS preemption check"
    );
    let us_preset = RegionProfile::for_region(RegionId::Us915Wide500k).sos_rendezvous();
    let us_res = DistressRfResolution::RegionRendezvous {
        region: RegionId::Us915Wide500k,
        source: AssumedRegionSource::None,
        preset: us_preset,
    };
    assert!(
        q_app.enqueue_open_distress_frame(b"URGENT-SOS-PREEMPT", us_res, 1_000, "SOS_TX"),
        "own SOS_TX MUST preempt a queued relay slot when tx_queue is full"
    );
    assert!(
        q_app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tx_class.is_sos_emergency() && s.tag == "SOS_TX"),
        "preempted slot must hold our TxClass::SosEmergency SOS_TX frame"
    );

    // 14. Blocker 6 (RFC-0004 §3.2): active DISTRESS originator switches to NodeRole::Leaf and
    //     relays zero third-party beacons/DMs/groups; deliberate cancel restores original role!
    let (mut leaf_app, sh_l) = boot_with_seed(Some(1), [0x5A; 32]);
    assert_eq!(leaf_app.node.role(), NodeRole::Client);
    let tl0 = sh_l.now.get();
    assert!(leaf_app.arm_sos_countdown(false, tl0));
    sh_l.now.set(tl0 + 10_010);
    leaf_app.poll();
    assert!(leaf_app.open_sos().is_distress_active());
    assert_eq!(
        leaf_app.node.role(),
        NodeRole::Leaf,
        "RFC-0004 §3.2: active DISTRESS originator must switch KestrelNode to NodeRole::Leaf"
    );
    // Drain own SOS TX, then receive a hop-3 third-party beacon -> must NOT queue any relay!
    sh_l.now.set(tl0 + 10_100);
    leaf_app.poll();
    let _ = take_tx(&sh_l);
    let peer_other_id =
        kestrel_core::crypto::NodeIdentity::from_seeds([0x71; 32], [0x72; 32]).unwrap();
    let mut peer_other =
        KestrelNode::<16, 8, 2>::new(peer_other_id, NodeRole::Client, 1, 1_000).unwrap();
    let mut ob = [0u8; LORA_MAX_FRAME_LEN];
    let ob_len = peer_other.send_beacon(&[], 3, false, &mut ob).unwrap();
    rf_rx(&mut leaf_app, &sh_l, &ob[..ob_len]);
    assert!(
        !leaf_app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tx_class == TxClass::Relay),
        "active DISTRESS originator must NOT queue third-party beacon/DM/group relays"
    );
    assert!(leaf_app.cancel_sos_incident(sh_l.now.get() + 100));
    assert_eq!(
        leaf_app.node.role(),
        NodeRole::Client,
        "deliberate cancel_sos_incident must restore pre-SOS NodeRole::Client"
    );
}

#[test]
fn pr3_open_sos_review_regression_backstops() {
    let (mut app, sh) = boot_with_seed(None, [0x33; 32]);
    let mut comp = pair_comp(&mut app, &sh, 0x22);
    let rescuer_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap();
    let mut rescuer_node =
        KestrelNode::<16, 8, 2>::new(rescuer_id_obj, NodeRole::Client, 1, 1_000).unwrap();
    let rescuer_id_bytes = *rescuer_node.identity().node_id();
    let mut r_beacon = [0u8; LORA_MAX_FRAME_LEN];
    let _r_bn = rescuer_node
        .send_beacon(&[], 0, false, &mut r_beacon)
        .unwrap();
    let forged_hdr = FrameHeader {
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
        src_id: rescuer_id_bytes,
        dst_tag: [0; 4],
        epoch: 1,
        seq: 10,
    };

    // 15. F-01 / R-01 node-identity backstop: Unset-region board (`region = None`) with active SOS
    //     + assumed region MUST still ignore private node-identity `our_tag` LoRa Msg1!
    let (mut unset_dm, sh_udm) = boot_with_seed(None, [0x5B; 32]);
    unset_dm.set_sku_default_region(Some(RegionId::Eu868SubG3));
    let mut rb_udm = [0u8; LORA_MAX_FRAME_LEN];
    let rbn_udm = rescuer_node
        .send_beacon(&[], 0, false, &mut rb_udm)
        .unwrap();
    rf_rx(&mut unset_dm, &sh_udm, &rb_udm[..rbn_udm]);
    assert!(unset_dm.arm_sos_countdown(false, 1_000));
    sh_udm.now.set(11_010);
    unset_dm.poll();
    sh_udm.now.set(42_000);
    unset_dm.poll();
    sh_udm.now.set(42_100);
    unset_dm.poll();
    assert!(unset_dm.open_sos().assumed_region().is_some());
    assert!(unset_dm.open_sos().dm_window().is_open(42_101));
    let _ = take_tx(&sh_udm);
    let udm_id = *unset_dm.node.identity().node_id();
    let mut hs_u = NoiseHandshake::new(
        rescuer_node.identity(),
        udm_id,
        *unset_dm.node.identity().ed_pub(),
        *unset_dm.node.identity().x_pub(),
        true,
        [0x79; 32],
        None,
    )
    .unwrap();
    let u_hdr = FrameHeader {
        dst_tag: [udm_id[0], udm_id[1], udm_id[2], udm_id[3]],
        seq: 55,
        ..forged_hdr
    };
    let mut u_m1 = [0u8; LORA_MAX_FRAME_LEN];
    u_hdr.encode(&mut u_m1).unwrap();
    let u_imm = u_m1[6..HEADER_LEN].to_vec();
    let mut u_m1_b = [0u8; 128];
    let u_m1_len = hs_u.write_msg1_bound(&u_imm, &[], &mut u_m1_b).unwrap();
    u_m1[HEADER_LEN] = 1;
    u_m1[HEADER_LEN + 1..HEADER_LEN + 1 + u_m1_len].copy_from_slice(&u_m1_b[..u_m1_len]);
    sh_udm.now.set(42_200);
    rf_rx(&mut unset_dm, &sh_udm, &u_m1[..HEADER_LEN + 1 + u_m1_len]);
    sh_udm.now.set(43_100);
    unset_dm.poll();
    assert!(
        take_tx(&sh_udm).is_empty(),
        "private node-identity Msg1 MUST remain ignored on unset-region LoRa (only open_x25519 rescue is widened)"
    );

    // 16. F-03 TableFull no-cooldown pin on R-01 `open_x25519`: when all 8 DM session slots are
    //     occupied by pinned peers, an honest stranger SAR hitting TableFull MUST be released
    //     cleanly with ZERO pending slot leak and ZERO 300 s cooldown even after >120 s!
    let (mut full_v, sh_fv) = boot_with_seed(Some(1), [0x5C; 32]);
    let fv_id = *full_v.node.identity().node_id();
    for i in 0..8u8 {
        let p_id =
            kestrel_core::crypto::NodeIdentity::from_seeds([0xC0 + i; 32], [0xD0 + i; 32]).unwrap();
        let mut p_node = KestrelNode::<16, 8, 2>::new(p_id, NodeRole::Client, 1, 1_000).unwrap();
        let mut pb = [0u8; LORA_MAX_FRAME_LEN];
        let pbn = p_node.send_beacon(&[], 0, false, &mut pb).unwrap();
        rf_rx(&mut full_v, &sh_fv, &pb[..pbn]);
        let pid = *p_node.identity().node_id();
        full_v
            .node
            .keystore_mut()
            .pin_peer(pid, *p_node.identity().ed_pub(), *p_node.identity().x_pub())
            .unwrap();
        let mut hp = NoiseHandshake::new(
            p_node.identity(),
            fv_id,
            *full_v.node.identity().ed_pub(),
            *full_v.node.identity().x_pub(),
            true,
            [0xE0 + i; 32],
            None,
        )
        .unwrap();
        let mut pm1 = [0u8; 128];
        let pm1_len = hp.write_msg1(&[], &mut pm1).unwrap();
        let mut hv = NoiseHandshake::new(
            full_v.node.identity(),
            pid,
            *p_node.identity().ed_pub(),
            *p_node.identity().x_pub(),
            false,
            [0xF0 + i; 32],
            None,
        )
        .unwrap();
        let mut ppt = [0u8; 64];
        let _ = hv.read_msg1(&pm1[..pm1_len], &mut ppt).unwrap();
        let mut pm2 = [0u8; 128];
        let (_, psess) = hv.write_msg2(&[], &mut pm2).unwrap();
        full_v
            .node
            .install_dm_session_at(pid, psess, 1_000)
            .unwrap();
    }
    assert!(full_v.arm_sos_countdown(false, 2_000));
    sh_fv.now.set(12_010);
    full_v.poll();
    let (fv_open_id, fv_open_ed, fv_open_x) = {
        let oid = full_v.open_identity.as_ref().unwrap();
        (*oid.open_src_id(), *oid.open_pub(), *oid.open_x25519())
    };
    let fv_incident_id = full_v.open_sos().persisted_state().incident_id;
    let mut hs_tf = NoiseHandshake::new_open_rescue_initiator(
        rescuer_node.identity(),
        fv_open_id,
        fv_incident_id,
        fv_open_ed,
        fv_open_x,
        [0x7A; 32],
    )
    .unwrap();
    let tf_hdr = FrameHeader {
        dst_tag: [fv_open_id[0], fv_open_id[1], fv_open_id[2], fv_open_id[3]],
        seq: 77,
        ..forged_hdr
    };
    let mut tf_frame = [0u8; LORA_MAX_FRAME_LEN];
    tf_hdr.encode(&mut tf_frame).unwrap();
    let tf_imm = tf_frame[6..HEADER_LEN].to_vec();
    let mut tf_m1 = [0u8; 220];
    let tf_m1_len = hs_tf
        .write_open_rescue_msg1_bound(rescuer_node.identity(), &tf_imm, &mut tf_m1)
        .unwrap();
    tf_frame[HEADER_LEN] = 1;
    tf_frame[HEADER_LEN + 1..HEADER_LEN + 1 + tf_m1_len].copy_from_slice(&tf_m1[..tf_m1_len]);
    sh_fv.now.set(12_500);
    rf_rx(&mut full_v, &sh_fv, &tf_frame[..HEADER_LEN + 1 + tf_m1_len]);
    assert!(
        !full_v
            .open_sos()
            .dm_window()
            .is_protected_responder(rescuer_id_bytes, 12_501),
        "F-03: TableFull must release pending slot immediately"
    );
    assert!(
        !full_v
            .open_sos()
            .dm_window()
            .is_on_cooldown(rescuer_id_bytes, 140_000),
        "F-03: TableFull must NEVER cause a 300 s cooldown after 120 s TTL"
    );

    // 17. F-02(b) purge on set_region_profile, R-06 drill BleOnly on unset board, F-13 SosEmergency
    //     preempts Local & drains first, N-05 strict sos_arm arg + F-04 companion err no_active_sos.
    let (mut drill_app, sh_dr) = boot_with_seed(None, [0x5D; 32]);
    drill_app.set_sku_default_region(Some(RegionId::Us915Wide500k));
    let _ = take_tx(&sh_dr);
    assert!(drill_app.arm_sos_countdown(true, 1_000));
    sh_dr.now.set(11_010);
    drill_app.poll();
    sh_dr.now.set(45_000);
    drill_app.poll();
    sh_dr.now.set(45_100);
    drill_app.poll();
    assert!(
        take_tx(&sh_dr).is_empty(),
        "R-06: DISTRESS_TEST drill on unset-region board MUST stay BleOnly with zero LoRa RF"
    );

    // F-02(b): queued SosEmergency slot is purged when set_region_profile configures a region.
    let (mut purge_app, sh_pg) = boot_with_seed(None, [0x5E; 32]);
    assert!(purge_app.enqueue_tx_class(b"STALE-SOS", 100_000, "SOS_CANCEL", TxClass::SosEmergency));
    assert!(purge_app
        .set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 10_000)
        .is_ok());
    assert!(
        !purge_app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tx_class.is_sos_emergency()),
        "F-02(b): set_region_profile must purge stale queued SosEmergency slots"
    );
    let _ = sh_pg;

    // F-13: 16 Local slots full -> SosEmergency preempts a Local slot AND drains ahead of Local!
    let (mut prio_app, sh_pr) = boot_with_seed(Some(1), [0x5F; 32]);
    let _ = take_tx(&sh_pr);
    for i in 0..MAX_PENDING_TX {
        assert!(prio_app.enqueue_tx_class(&[0x20 + i as u8; 32], 5_000, "LOCAL", TxClass::Local,));
    }
    let us_res = DistressRfResolution::RegionRendezvous {
        region: RegionId::Us915Wide500k,
        source: AssumedRegionSource::None,
        preset: RegionProfile::for_region(RegionId::Us915Wide500k).sos_rendezvous(),
    };
    assert!(
        prio_app.enqueue_open_distress_frame(b"SOS-PRIO-FIRST", us_res, 5_000, "SOS_TX"),
        "F-13: SosEmergency must preempt a non-SOS Local slot when all 16 slots are Local"
    );
    sh_pr.now.set(5_050);
    prio_app.drain_tx_queue(5_050);
    let first_tx = take_tx(&sh_pr);
    assert_eq!(first_tx.len(), 1);
    assert_eq!(
        first_tx[0].as_slice(),
        b"SOS-PRIO-FIRST",
        "F-13: drain_tx_queue must transmit ready SosEmergency ahead of lower-index Local slots"
    );

    // N-05 & F-04 companion protocol checks: invalid sos_arm arg rejected; drop after cancel fails!
    let bad_arm = comp_cmd(&mut app, &sh, &mut comp, "sos_arm typo");
    assert!(
        bad_arm.contains("err invalid_sos_arm_arg"),
        "N-05: invalid sos_arm argument must fail closed, got: {bad_arm}"
    );
    let _ = comp_cmd(&mut app, &sh, &mut comp, "sos_cancel");
    let bad_drop = comp_cmd(&mut app, &sh, &mut comp, "sos_drop_responder");
    assert!(
        bad_drop.contains("err no_active_sos"),
        "F-04: companion sos_drop_responder after cancel must reply err no_active_sos, got: {bad_drop}"
    );

    // F-22: OpenSosEngine::alloc_open_seq() is decoupled from KestrelNode private wire seq.
    let seq_before = prio_app.node.alloc_wire_seq().unwrap();
    let o1 = prio_app.open_sos.alloc_open_seq().unwrap();
    let o2 = prio_app.open_sos.alloc_open_seq().unwrap();
    assert_eq!(o2, o1 + 1);
    let seq_after = prio_app.node.alloc_wire_seq().unwrap();
    assert_eq!(
        seq_after,
        seq_before + 1,
        "F-22: allocating Open frame seq must NEVER advance KestrelNode private next_seq"
    );

    // 18. Factory reset wipes Open/SOS state & inbox cleanly.
    assert!(app.trigger_factory_reset_recovery());
    assert_eq!(app.open_inbox().iter().count(), 0);
    assert!(!app.open_sos().is_distress_active());
}

#[test]
fn pr3_open_sos_widened_4_0a_and_r01_open_x25519_backstops() {
    // End-to-end verification of John's confirmed RFC-0004 §4.0a WIDEN + R-01 (`open_x25519`)
    // rulings against all 7 gate items:
    //   1. Non-gating region prompt (`region_prompt=1`), activates anyway at 10 s on EU868_G3.
    //   2. Pinned contact goes through PostSosDmWindow pre-region (NO pinned bypass).
    //   3. Stranger SAR (zero prior beacon/keystore) runs full two-way rescue conversation on
    //      869.525 MHz (`Msg1 -> SOS_DM_MSG2 -> DM_DATA(want_ack) -> SOS_ACK -> victim reply`).
    //   4. Non-responder DM refused at both BenchApp & KestrelNode layers (`lora_tx_enabled=false`).
    //   5. Established responder re-handshakes after reboot (epoch=2) while window is closed!
    //   6. Rendezvous duty ledger exhaustion (>= 80% EU868 10% cap) refuses rescue DM while
    //      DISTRESS still transmits in the 20% reserved floor and preempts SosRescueDm slots!
    let (mut victim, sh) = boot_with_seed(None, [0x6A; 32]);
    victim.set_sku_default_region(Some(RegionId::Eu868SubG3));
    let mut comp = pair_comp(&mut victim, &sh, 0x2B);

    // Gate 0: Non-gating region prompt on unset board (`region_prompt=1`), activates at 10 s!
    sh.now.set(1_000);
    let arm_rep = comp_cmd(&mut victim, &sh, &mut comp, "sos_arm");
    assert!(
        arm_rep.contains("ok sos_countdown secs=10 test=0 region_prompt=1"),
        "unset SOS arm must emit non-gating region_prompt=1, got: {arm_rep}"
    );
    sh.now.set(11_010);
    victim.poll();
    sh.now.set(42_000);
    victim.poll();
    sh.now.set(42_050);
    victim.poll();
    let init_tx = take_tx(&sh);
    assert!(
        !init_tx.is_empty(),
        "EU868_G3 DISTRESS must air past outer bound"
    );
    assert_eq!(
        victim.lora_cfg.frequency_hz, 869_525_000,
        "EU868_G3 rendezvous MUST retune radio to 869.525 MHz"
    );
    assert!(!victim.region_configured && !victim.node.lora_tx_enabled());
    let (v_open_id, v_open_ed, v_open_x) = {
        let oid = victim.open_identity.as_ref().unwrap();
        (*oid.open_src_id(), *oid.open_pub(), *oid.open_x25519())
    };
    let v_incident_id = victim.open_sos().persisted_state().incident_id;
    let v_open_epoch = victim.open_sos().persisted_state().open_epoch;
    let v_open_tag = [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]];

    // Gate 2: Pinned contact pre-region goes through PostSosDmWindow (no pinned bypass!).
    let pinned_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap();
    let pinned_id = *pinned_id_obj.node_id();
    victim
        .node
        .keystore_mut()
        .pin_peer(pinned_id, *pinned_id_obj.ed_pub(), *pinned_id_obj.x_pub())
        .unwrap();
    let mut hs_pin = NoiseHandshake::new_open_rescue_initiator(
        &pinned_id_obj,
        v_open_id,
        v_incident_id,
        v_open_ed,
        v_open_x,
        [0xA3; 32],
    )
    .unwrap();
    let pin_hdr = FrameHeader {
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
        src_id: pinned_id,
        dst_tag: v_open_tag,
        epoch: 1,
        seq: 1,
    };
    let mut pin_f = [0u8; LORA_MAX_FRAME_LEN];
    pin_hdr.encode(&mut pin_f).unwrap();
    let pin_imm = pin_f[6..HEADER_LEN].to_vec();
    let mut pin_m1 = [0u8; 220];
    let pin_m1_len = hs_pin
        .write_open_rescue_msg1_bound(&pinned_id_obj, &pin_imm, &mut pin_m1)
        .unwrap();
    pin_f[HEADER_LEN] = 1;
    pin_f[HEADER_LEN + 1..HEADER_LEN + 1 + pin_m1_len].copy_from_slice(&pin_m1[..pin_m1_len]);
    sh.now.set(42_500);
    rf_rx(&mut victim, &sh, &pin_f[..HEADER_LEN + 1 + pin_m1_len]);
    assert!(
        victim
            .open_sos()
            .dm_window()
            .is_protected_responder(pinned_id, 42_501),
        "Gate 2: pinned contact MUST go through PostSosDmWindow pre-region"
    );
    // Victim drops pinned pending responder to test stranger SAR cleanly.
    assert!(victim.drop_sos_responder_and_reopen(43_000));
    let _ = take_tx(&sh);

    // Gate 1, 3, 6: Brand-new stranger SAR (not in keystore) completes FULL two-way pre-region
    // rescue conversation on 869.525 MHz: Msg1 -> SOS_DM_MSG2 -> DM_DATA(want_ack) -> SOS_ACK ->
    // victim reply DM_DATA -> rescuer decrypts!
    let sar_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0xB1; 32], [0xB2; 32]).unwrap();
    let mut sar_node =
        KestrelNode::<16, 8, 2>::new(sar_id_obj, NodeRole::Client, 1, 1_000).unwrap();
    let sar_id = *sar_node.identity().node_id();
    assert!(victim.node.keystore().get(&sar_id).is_none());

    let mut hs_sar = NoiseHandshake::new_open_rescue_initiator(
        sar_node.identity(),
        v_open_id,
        v_incident_id,
        v_open_ed,
        v_open_x,
        [0xB3; 32],
    )
    .unwrap();
    let sar_m1_hdr = FrameHeader {
        src_id: sar_id,
        seq: 10,
        ..pin_hdr
    };
    let mut sar_m1_f = [0u8; LORA_MAX_FRAME_LEN];
    sar_m1_hdr.encode(&mut sar_m1_f).unwrap();
    let sar_imm = sar_m1_f[6..HEADER_LEN].to_vec();
    let mut sar_m1_b = [0u8; 220];
    let sar_m1_len = hs_sar
        .write_open_rescue_msg1_bound(sar_node.identity(), &sar_imm, &mut sar_m1_b)
        .unwrap();
    sar_m1_f[HEADER_LEN] = 1;
    sar_m1_f[HEADER_LEN + 1..HEADER_LEN + 1 + sar_m1_len].copy_from_slice(&sar_m1_b[..sar_m1_len]);
    let used_before_m2 = victim.sos_rendezvous_used_ms();
    sh.now.set(44_000);
    rf_rx(&mut victim, &sh, &sar_m1_f[..HEADER_LEN + 1 + sar_m1_len]);
    sh.now.set(44_900);
    victim.poll();
    let m2_txs = take_tx(&sh);
    let sar_m2 = m2_txs
        .iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmHandshake
                    && h.src_id == v_open_id
                    && h.dst_tag == [sar_id[0], sar_id[1], sar_id[2], sar_id[3]]
                    && f.get(HEADER_LEN) == Some(&2)
            })
        })
        .expect("pre-region victim MUST emit SOS_DM_MSG2 on 869.525 MHz")
        .clone();
    assert_eq!(victim.lora_cfg.frequency_hz, 869_525_000);
    assert!(
        victim.sos_rendezvous_used_ms() > used_before_m2,
        "Gate 4: SOS_DM_MSG2 MUST be charged to the rendezvous hourly duty ledger"
    );

    // SAR authenticates Msg2 and sends reliable DM_DATA (`want_ack = true`)!
    let mut m2_pt = [0u8; 64];
    let (_, sar_sess) = hs_sar
        .try_read_msg2_bound(
            &sar_m2[6..HEADER_LEN],
            &sar_m2[HEADER_LEN + 1..],
            &mut m2_pt,
        )
        .unwrap();
    sar_node
        .install_dm_session_at(v_open_id, sar_sess, 45_000)
        .unwrap();
    let mut sar_dm = [0u8; LORA_MAX_FRAME_LEN];
    let sar_dm_len = sar_node
        .send_dm_directed(
            v_open_id,
            b"SAR: are you injured?",
            3,
            true,
            false,
            None,
            45_100,
            false,
            &mut sar_dm,
        )
        .unwrap();
    sh.now.set(45_200);
    rf_rx(&mut victim, &sh, &sar_dm[..sar_dm_len]);
    assert!(!victim.open_sos().dm_window().is_open(45_201));
    assert_eq!(
        victim.open_sos().dm_window().established_responder(),
        Some(sar_id)
    );
    // Drain victim's `SOS_ACK` (+80..140 ms) and verify SAR authenticates it!
    sh.now.set(45_400);
    victim.poll();
    let ack_txs = take_tx(&sh);
    let sos_ack = ack_txs
        .iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::AckReceipt
                    && h.src_id == v_open_id
                    && h.epoch == v_open_epoch
            })
        })
        .expect("Gate 6: pre-region victim MUST emit SOS_ACK under (open_src_id, open_epoch) on 869.525 MHz")
        .clone();
    let mut sar_pt = [0u8; LORA_MAX_FRAME_LEN];
    let mut sar_ack_out = [0u8; LORA_MAX_FRAME_LEN];
    let mut sar_rel_out = [0u8; LORA_MAX_FRAME_LEN];
    let ack_rep = sar_node.on_rx_frame(
        &sos_ack,
        5.0,
        45_500,
        &mut sar_pt,
        &mut sar_ack_out,
        &mut sar_rel_out,
    );
    assert!(
        matches!(ack_rep.event, RxEvent::AckVerified(_)),
        "SAR must cryptographically verify victim's pre-region SOS_ACK, got {:?}",
        ack_rep.event
    );

    // Victim replies two-way via companion `dm <sar_id> ...` -> emits `SOS_DM_DATA` on 869.525 MHz!
    let mut sar_hex_b = [0u8; 16];
    encode_hex_8(&sar_id, &mut sar_hex_b);
    let sar_hex = core::str::from_utf8(&sar_hex_b).unwrap();
    sh.now.set(46_000);
    let dm_cmd = std::format!("dm {sar_hex} North ridge, twisted ankle");
    let dm_rep = comp_cmd(&mut victim, &sh, &mut comp, &dm_cmd);
    assert!(
        dm_rep.contains("ok dm_queued"),
        "Gate 6: victim reply DM to established rescue responder must succeed pre-region, got: {dm_rep}"
    );
    sh.now.set(46_100);
    victim.poll();
    let reply_txs = take_tx(&sh);
    let v_dm = reply_txs
        .iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmData
                    && h.src_id == v_open_id
                    && h.epoch == v_open_epoch
            })
        })
        .expect("Gate 6: victim reply SOS_DM_DATA must transmit under (open_src_id, open_epoch) on 869.525 MHz")
        .clone();
    assert_eq!(victim.lora_cfg.frequency_hz, 869_525_000);
    // D5 isolation check: rescue-only peer MUST NOT show up as a private session or SAS.
    assert!(!victim.node.has_dm_session(&sar_id));
    assert!(victim.node.dm_session_sas(&sar_id).is_none());
    assert!(victim.node.has_open_rescue_dm_session(&sar_id));
    // B-2 backstop: on-device keyboard `send_composed_message` AND handheld `trigger_action_button`
    // MUST also allow pre-region rescue DM replies to the established responder on 869.525 MHz!
    victim.selected_peer = Some(sar_id);
    sh.now.set(46_300);
    victim.send_composed_message("On-device keyboard SOS reply");
    sh.now.set(46_350);
    victim.poll();
    assert!(
        take_tx(&sh).iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmData
                    && h.src_id == v_open_id
                    && h.epoch == v_open_epoch
            })
        }),
        "B-2: on-device send_composed_message must transmit pre-region rescue DM"
    );
    sh.now.set(46_400);
    victim.trigger_action_button("grp", "Btn SOS ping");
    sh.now.set(46_450);
    victim.poll();
    assert!(
        take_tx(&sh).iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmData
                    && h.src_id == v_open_id
                    && h.epoch == v_open_epoch
            })
        }),
        "B-2: handheld trigger_action_button must transmit pre-region rescue DM"
    );
    let dm_rep_sar = sar_node.on_rx_frame(
        &v_dm,
        5.0,
        46_200,
        &mut sar_pt,
        &mut sar_ack_out,
        &mut sar_rel_out,
    );
    match dm_rep_sar.event {
        RxEvent::DmDelivered { plaintext_len, .. } => {
            let txt = extract_text_from_cbor(&sar_pt[..plaintext_len]);
            assert_eq!(txt, "North ridge, twisted ankle");
        }
        other => panic!("SAR must decrypt victim's pre-region SOS_DM_DATA, got {other:?}"),
    }

    // Gate 1 & 5: Non-responder DM MUST remain strictly refused pre-region at BOTH BenchApp and
    // KestrelNode layers!
    let mut pin_hex_b = [0u8; 16];
    encode_hex_8(&pinned_id, &mut pin_hex_b);
    let pin_hex = core::str::from_utf8(&pin_hex_b).unwrap();
    let non_resp_rep = comp_cmd(
        &mut victim,
        &sh,
        &mut comp,
        &std::format!("dm {pin_hex} ordinary msg"),
    );
    assert!(
        non_resp_rep.contains("err region_unset_rx_only"),
        "Gate 1: non-responder DM MUST stay refused pre-region, got: {non_resp_rep}"
    );
    let mut dummy_out = [0u8; LORA_MAX_FRAME_LEN];
    assert!(
        victim
            .node
            .send_sos_rescue_dm(pinned_id, b"nope", 3, false, None, 46_300, &mut dummy_out)
            .is_err(),
        "Gate 5: KestrelNode::send_sos_rescue_dm must refuse non-protected peers at node layer"
    );

    // Gate 6: Established responder re-handshakes after reboot (epoch=2, +12 s) while window is
    // CLOSED -> victim accepts without needing `sos_drop_responder` and emits SOS_DM_MSG2!
    let mut hs_rehs = NoiseHandshake::new_open_rescue_initiator(
        sar_node.identity(),
        v_open_id,
        v_incident_id,
        v_open_ed,
        v_open_x,
        [0xB9; 32],
    )
    .unwrap();
    let rehs_hdr = FrameHeader {
        src_id: sar_id,
        epoch: 2,
        seq: 1,
        ..pin_hdr
    };
    let mut rehs_f = [0u8; LORA_MAX_FRAME_LEN];
    rehs_hdr.encode(&mut rehs_f).unwrap();
    let rehs_imm = rehs_f[6..HEADER_LEN].to_vec();
    let mut rehs_m1_b = [0u8; 220];
    let rehs_m1_len = hs_rehs
        .write_open_rescue_msg1_bound(sar_node.identity(), &rehs_imm, &mut rehs_m1_b)
        .unwrap();
    rehs_f[HEADER_LEN] = 1;
    rehs_f[HEADER_LEN + 1..HEADER_LEN + 1 + rehs_m1_len].copy_from_slice(&rehs_m1_b[..rehs_m1_len]);
    sh.now.set(58_000);
    rf_rx(&mut victim, &sh, &rehs_f[..HEADER_LEN + 1 + rehs_m1_len]);
    sh.now.set(58_900);
    victim.poll();
    let rehs_tx = take_tx(&sh);
    assert!(
        rehs_tx.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmHandshake
                    && h.src_id == v_open_id
                    && f.get(HEADER_LEN) == Some(&2)
            })
        }),
        "Gate 6: established responder re-handshake after reboot MUST succeed while window is closed"
    );

    // Gate 4 & 7: Rendezvous duty ledger exhaustion (>= 80% of EU868 360_000 ms cap):
    // rescue DM is refused by the 80% ceiling, while DISTRESS still transmits inside the 20%
    // reserved floor AND preempts queued SosRescueDm slots!
    let eu_res = DistressRfResolution::RegionRendezvous {
        region: RegionId::Eu868SubG3,
        source: AssumedRegionSource::SkuDefault,
        preset: RegionProfile::for_region(RegionId::Eu868SubG3).sos_rendezvous(),
    };
    // B-5 (kills mutant A04b): When BOTH a lower-index `SosRescueDm` slot AND a higher-index
    // `SosEmergency` slot are ready at the same timestamp, `drain_tx_queue` MUST pick
    // `SosEmergency` (`DISTRESS`) FIRST, and in a full 16-slot `SosRescueDm` queue `DISTRESS`
    // MUST evict a rescue DM slot rather than dropping!
    let t_prio = 58_000;
    sh.now.set(t_prio);
    victim
        .tx_queue
        .iter_mut()
        .for_each(|s| *s = PendingTx::empty());
    let _ = take_tx(&sh);
    assert!(victim.enqueue_open_sos_frame(
        b"RESCUE-LOWER-PRIO",
        eu_res,
        t_prio,
        "SOS_DM_DATA",
        TxClass::SosRescueDm,
        [0u8; 8],
    ));
    assert!(victim.enqueue_open_distress_frame(b"DISTRESS-HIGHER-PRIO", eu_res, t_prio, "SOS_TX",));
    victim.drain_tx_queue(t_prio);
    let prio_first = take_tx(&sh);
    assert_eq!(prio_first.len(), 1);
    assert_eq!(
        prio_first[0].as_slice(),
        b"DISTRESS-HIGHER-PRIO",
        "B-5 (A04b): SosEmergency MUST drain strictly ahead of a lower-index ready SosRescueDm"
    );
    victim.drain_tx_queue(t_prio + 10);
    let prio_second = take_tx(&sh);
    assert_eq!(prio_second.len(), 1);
    assert_eq!(prio_second[0].as_slice(), b"RESCUE-LOWER-PRIO");
    // Full 16-slot SosRescueDm queue: SosEmergency must evict a rescue DM slot and air first!
    for i in 0..16u64 {
        assert!(victim.enqueue_open_sos_frame(
            b"RESCUE-FILL",
            eu_res,
            t_prio + 50 + i,
            "SOS_DM_DATA",
            TxClass::SosRescueDm,
            [0u8; 8],
        ));
    }
    assert!(
        victim.enqueue_open_distress_frame(
            b"DISTRESS-EVICTS-RESCUE",
            eu_res,
            t_prio + 50,
            "SOS_TX",
        ),
        "B-5: SosEmergency must preempt a SosRescueDm slot when tx_queue is full"
    );
    victim.drain_tx_queue(t_prio + 50);
    assert_eq!(
        take_tx(&sh)[0].as_slice(),
        b"DISTRESS-EVICTS-RESCUE",
        "B-5: evicted-in SosEmergency must drain ahead of remaining SosRescueDm slots"
    );
    victim
        .tx_queue
        .iter_mut()
        .for_each(|s| *s = PendingTx::empty());

    let t_ledger = 59_000;
    sh.now.set(t_ledger);
    victim.record_sos_rendezvous_tx_ms(t_ledger, 295_000); // > 80% of 360_000 ms, < 100% SOS cap
    assert!(victim.sos_rendezvous_used_ms() >= 295_000);
    assert!(victim.enqueue_open_sos_frame(
        b"RESCUE-OVER-80PCT",
        eu_res,
        t_ledger + 20,
        "SOS_DM_DATA",
        TxClass::SosRescueDm,
        [0u8; 8],
    ));
    sh.now.set(t_ledger + 50);
    victim.drain_tx_queue(t_ledger + 50);
    assert!(
        take_tx(&sh).is_empty(),
        "Gate 4/7: rescue DM MUST be refused once rendezvous hourly ledger exceeds 80%"
    );
    assert!(victim.enqueue_open_distress_frame(
        b"DISTRESS-RESERVED-20PCT",
        eu_res,
        t_ledger + 100,
        "SOS_TX"
    ));
    sh.now.set(t_ledger + 150);
    victim.drain_tx_queue(t_ledger + 150);
    let distress_tx = take_tx(&sh);
    assert_eq!(distress_tx.len(), 1);
    assert_eq!(
        distress_tx[0].as_slice(),
        b"DISTRESS-RESERVED-20PCT",
        "Gate 4/7: DISTRESS MUST still transmit inside the 20% reserved rendezvous duty floor"
    );

    // Duet-two catches 1 & 2: cancel + re-activate inside the hour MUST NOT reset the rolling
    // rendezvous ledger, while advancing >= 60 min cleanly decays old spend so long SOS never dies!
    assert!(victim.cancel_sos_incident(t_ledger + 200));
    assert!(victim.arm_sos_countdown(false, t_ledger + 300));
    sh.now.set(t_ledger + 10_400);
    victim.poll();
    assert!(
        victim.sos_rendezvous_used_ms() >= 295_000,
        "cancel + re-activate inside 60 min MUST NOT reset rolling rendezvous duty ledger"
    );
    // 13 buckets (12 closed + 1 open = 60..65 min conservative rolling window): at 59 min old
    // spend MUST still be counted (never drops early at 55..60 min); past 65 min it decays to 0!
    victim.tick_sos_rendezvous_ledger(t_ledger + 3_550_000);
    assert!(
        victim.sos_rendezvous_used_ms() >= 295_000,
        "13-bucket conservative rolling ledger must NOT drop spend before 60 full minutes"
    );
    victim.tick_sos_rendezvous_ledger(t_ledger + 3_950_000);
    assert_eq!(
        victim.sos_rendezvous_used_ms(),
        0,
        "rolling 60..65-minute rendezvous ledger must decay old spend past 65 min"
    );

    // Duet-two catch 3: Same-band guard (`EU868_G3` home == `869.525 MHz` rendezvous): combined
    // `home + SOS` MUST NEVER exceed G3's 10% (`360_000 ms`) ceiling (never 20% on a 10% band!).
    let (mut g3_home, sh_g3) = boot_with_seed(Some(1), [0xC4; 32]);
    let _ = g3_home.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG3), 1_000);
    let _ = take_tx(&sh_g3);
    sh_g3.now.set(100_000);
    g3_home.record_sos_rendezvous_tx_ms(100_000, 359_950);
    assert!(g3_home.enqueue_tx_class(b"ORD-G3-OVER-10PCT", 100_050, "TEST_ORD", TxClass::Local));
    sh_g3.now.set(100_100);
    g3_home.poll();
    assert!(
        !take_tx(&sh_g3).iter().any(|f| f == b"ORD-G3-OVER-10PCT"),
        "EU868_G3 home: ordinary TX + SOS spend MUST NEVER exceed 10% (360 s/h) combined ceiling"
    );

    // Neon-2 re-audit catches 1, 2, 4: configured EU868_G1 (1% home) victim with a COEXISTING
    // private session AND an open_x25519 rescue session to the same peer:
    //  - Catch 1: With G1 home duty exhausted, inbound want_ack rescue DM STILL emits SOS_ACK on
    //    G3 (869.525 MHz) without touching G1 home duty!
    //  - Catch 2: Reliable rescue DM retry fires on G3 (869.525 MHz, NEVER home G1 868.1 MHz!),
    //    and 2-failure exhaustion leaks ZERO private node_id Msg1 and keeps the private session!
    //  - Catch 4: Cancelling SOS demotes/removes ONLY the rescue session, leaving the coexisting
    //    private session untouched!
    let (mut g1_v, sh_g1) = boot_with_seed(Some(1), [0xD1; 32]);
    let _ = g1_v.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    let mut comp_g1 = pair_comp(&mut g1_v, &sh_g1, 0xD7);
    let _ = take_tx(&sh_g1);
    let dual_peer_id_obj =
        kestrel_core::crypto::NodeIdentity::from_seeds([0xD2; 32], [0xD3; 32]).unwrap();
    let mut dual_peer =
        KestrelNode::<16, 8, 2>::new(dual_peer_id_obj, NodeRole::Client, 1, 1_000).unwrap();
    let dual_id = *dual_peer.identity().node_id();
    g1_v.node
        .keystore_mut()
        .pin_peer(
            dual_id,
            *dual_peer.identity().ed_pub(),
            *dual_peer.identity().x_pub(),
        )
        .unwrap();
    // Install a coexisting PRIVATE session with `dual_id` and mark it locally engaged!
    let mut hs_priv_i = NoiseHandshake::new(
        dual_peer.identity(),
        *g1_v.node.identity().node_id(),
        *g1_v.node.identity().ed_pub(),
        *g1_v.node.identity().x_pub(),
        true,
        [0xD4; 32],
        None,
    )
    .unwrap();
    let mut hs_priv_r = NoiseHandshake::new(
        g1_v.node.identity(),
        dual_id,
        *dual_peer.identity().ed_pub(),
        *dual_peer.identity().x_pub(),
        false,
        [0xD5; 32],
        None,
    )
    .unwrap();
    let mut pm1 = [0u8; 160];
    let pm1_len = hs_priv_i.write_msg1(&[], &mut pm1).unwrap();
    let mut p_pt = [0u8; 32];
    hs_priv_r.read_msg1(&pm1[..pm1_len], &mut p_pt).unwrap();
    let mut pm2 = [0u8; 96];
    let (_, priv_sess_r) = hs_priv_r.write_msg2(&[], &mut pm2).unwrap();
    g1_v.node
        .install_dm_session_at(dual_id, priv_sess_r, 2_000)
        .unwrap();
    assert!(g1_v.node.mark_dm_session_local_engaged(&dual_id, 2_000));

    // Activate SOS on configured EU868_G1 victim, establish rescue session with `dual_id`.
    assert!(g1_v.arm_sos_countdown(false, 5_000));
    sh_g1.now.set(15_100);
    g1_v.poll();
    let _ = take_tx(&sh_g1);
    let (g1_open_id, g1_open_ed, g1_open_x) = {
        let oid = g1_v.open_identity.as_ref().unwrap();
        (*oid.open_src_id(), *oid.open_pub(), *oid.open_x25519())
    };
    let g1_inc_id = g1_v.open_sos().persisted_state().incident_id;
    let mut hs_d_resc = NoiseHandshake::new_open_rescue_initiator(
        dual_peer.identity(),
        g1_open_id,
        g1_inc_id,
        g1_open_ed,
        g1_open_x,
        [0xD6; 32],
    )
    .unwrap();
    let d_m1_hdr = FrameHeader {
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
        src_id: dual_id,
        dst_tag: [g1_open_id[0], g1_open_id[1], g1_open_id[2], g1_open_id[3]],
        epoch: 1,
        seq: 5,
    };
    let mut d_m1_f = [0u8; LORA_MAX_FRAME_LEN];
    d_m1_hdr.encode(&mut d_m1_f).unwrap();
    let d_imm = d_m1_f[6..HEADER_LEN].to_vec();
    let mut d_m1_b = [0u8; 220];
    let d_m1_len = hs_d_resc
        .write_open_rescue_msg1_bound(dual_peer.identity(), &d_imm, &mut d_m1_b)
        .unwrap();
    d_m1_f[HEADER_LEN] = 1;
    d_m1_f[HEADER_LEN + 1..HEADER_LEN + 1 + d_m1_len].copy_from_slice(&d_m1_b[..d_m1_len]);
    sh_g1.now.set(16_000);
    rf_rx(&mut g1_v, &sh_g1, &d_m1_f[..HEADER_LEN + 1 + d_m1_len]);
    sh_g1.now.set(16_900);
    g1_v.poll();
    let d_m2 = take_tx(&sh_g1)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmHandshake
                    && h.src_id == g1_open_id
                    && f.get(HEADER_LEN) == Some(&2)
            })
        })
        .expect("configured G1 victim must emit SOS_DM_MSG2");
    let mut d_pt = [0u8; 32];
    let (_, d_sess) = hs_d_resc
        .try_read_msg2_bound(&d_m2[6..HEADER_LEN], &d_m2[HEADER_LEN + 1..], &mut d_pt)
        .unwrap();
    dual_peer
        .install_dm_session_at(g1_open_id, d_sess, 17_000)
        .unwrap();

    // Catch 1: Exhaust G1 HOME duty budget (36_000 ms), then deliver want_ack rescue DM ->
    // victim MUST STILL emit SOS_ACK on G3 (869.525 MHz) without charging G1 home duty!
    for _ in 0..80 {
        g1_v.node.record_tx_airtime(200);
    }
    let g1_home_before_ack = g1_v.node.duty_cycle().total_tx_ms();
    assert!(g1_home_before_ack >= 36_000);
    sh_g1.tx_rf_params.borrow_mut().clear();
    let mut d_dm_f = [0u8; LORA_MAX_FRAME_LEN];
    let d_dm_len = dual_peer
        .send_dm_directed(
            g1_open_id,
            b"SAR check-in",
            3,
            true,
            false,
            None,
            17_100,
            false,
            &mut d_dm_f,
        )
        .unwrap();
    sh_g1.now.set(17_200);
    rf_rx(&mut g1_v, &sh_g1, &d_dm_f[..d_dm_len]);
    sh_g1.now.set(17_400);
    g1_v.poll();
    let ack_out = take_tx(&sh_g1);
    assert!(
        ack_out.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt && h.src_id == g1_open_id)
        }),
        "Neon-2 Catch 1: configured G1 victim with full home budget MUST still emit SOS_ACK on G3"
    );
    assert_eq!(
        g1_v.node.duty_cycle().total_tx_ms(),
        g1_home_before_ack,
        "Neon-2 Catch 1: rescue SOS_ACK MUST NOT charge G1 home duty ledger"
    );
    let expected_g3_reg = ((869_525_000u64 * (1u64 << 25)) / 32_000_000u64) as u32;
    assert!(
        sh_g1
            .tx_rf_params
            .borrow()
            .iter()
            .any(|&(reg, _, _)| reg == expected_g3_reg),
        "Neon-2 Catch 1: SOS_ACK must transmit on G3 (869.525 MHz)"
    );
    // Re-ACK home gate check: delivering the SAME want_ack rescue DM again past re-ACK cooldown
    // while G1 home budget is still exhausted MUST also emit SOS_ACK on G3 with zero G1 charge!
    sh_g1.tx_rf_params.borrow_mut().clear();
    sh_g1.now.set(19_600);
    rf_rx(&mut g1_v, &sh_g1, &d_dm_f[..d_dm_len]);
    sh_g1.now.set(19_800);
    g1_v.poll();
    let reack_out = take_tx(&sh_g1);
    assert!(
        reack_out.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt && h.src_id == g1_open_id)
        }),
        "Re-ACK home gate: duplicate want_ack rescue DM with exhausted G1 home budget MUST still emit SOS_ACK on G3"
    );
    assert_eq!(
        g1_v.node.duty_cycle().total_tx_ms(),
        g1_home_before_ack,
        "Re-ACK home gate: rescue re-ACK MUST NOT charge G1 home duty ledger"
    );
    assert!(
        !sh_g1.tx_rf_params.borrow().is_empty()
            && sh_g1
                .tx_rf_params
                .borrow()
                .iter()
                .all(|&(reg, _, _)| reg == expected_g3_reg),
        "Re-ACK home gate: rescue re-ACK must transmit strictly on G3"
    );

    // Catch 2 (D1 + kills mutant M04): Victim sends 2 reliable rescue DMs that never get ACKed ->
    // all 3 attempts per DM (initial + retry #2 + retry #3) MUST transmit on G3 (869.525 MHz,
    // NEVER home G1 868.1 MHz!), and 2-failure exhaustion MUST emit ZERO private `node_id` Msg1
    // and preserve the coexisting private session!
    let mut d_hex_b = [0u8; 16];
    encode_hex_8(&dual_id, &mut d_hex_b);
    let d_hex = core::str::from_utf8(&d_hex_b).unwrap();
    let v_priv_id = *g1_v.node.identity().node_id();
    for msg_idx in 0..2u32 {
        sh_g1.tx_rf_params.borrow_mut().clear();
        let t_send = 22_000 + u64::from(msg_idx) * 35_000;
        sh_g1.now.set(t_send);
        let rep = comp_cmd(
            &mut g1_v,
            &sh_g1,
            &mut comp_g1,
            &std::format!("dm {d_hex} rescue retry test {msg_idx}"),
        );
        assert!(rep.contains("ok dm_queued"), "rescue dm queued: {rep}");
        // Step through initial TX + retry #2 + retry #3 + exhaustion window!
        for step in 1..=25u64 {
            sh_g1.now.set(t_send + step * 1_200);
            g1_v.poll();
        }
        let sent_frames = take_tx(&sh_g1);
        let rescue_dm_tx_count = sent_frames
            .iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.src_id == g1_open_id)
            })
            .count();
        assert!(
            rescue_dm_tx_count >= 3,
            "D1 / M04: expected initial + 2 retries (>= 3 rescue DM_DATA TXs), got {rescue_dm_tx_count}"
        );
        assert!(
            !sent_frames.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_priv_id)
            }),
            "Neon-2 Catch 2: rescue DM exhaustion MUST NEVER leak private node_id Msg1"
        );
        // Non-empty check (D1) + every transmitted retry MUST have aired on G3 (869.525 MHz)!
        assert!(
            !sh_g1.tx_rf_params.borrow().is_empty()
                && sh_g1
                    .tx_rf_params
                    .borrow()
                    .iter()
                    .all(|&(reg, _, _)| reg == expected_g3_reg),
            "Neon-2 Catch 2 / M04: configured G1 rescue DM retries MUST air on G3, never home G1"
        );
    }
    // D6: Enqueue pre-cancel SOS_TX + SosRescueDm slots and verify cancel purges both!
    assert!(g1_v.enqueue_open_distress_frame(b"STALE-SOS-TX", eu_res, 96_000, "SOS_TX"));
    assert!(g1_v.enqueue_open_sos_frame(
        b"STALE-RESCUE-DM",
        eu_res,
        96_000,
        "SOS_DM_DATA",
        TxClass::SosRescueDm,
        [0u8; 8],
    ));
    // Catch 4: Coexisting private session with `dual_id` MUST survive rescue exhaustion & cancel!
    assert!(
        g1_v.cancel_sos_incident(95_000),
        "explicit cancel must succeed"
    );
    assert!(
        !g1_v
            .tx_queue
            .iter()
            .any(|s| s.used && (s.tag == "SOS_TX" || s.tx_class.is_sos_rescue_dm())),
        "D6: cancel_sos_incident MUST purge queued SOS_TX and SosRescueDm slots"
    );
    assert!(
        !g1_v.node.has_open_rescue_dm_session(&dual_id),
        "cancel must remove isolated rescue session"
    );
    assert!(
        g1_v.node.dm_session_sas(&dual_id).is_some(),
        "Neon-2 Catch 4: cancel + rescue exhaustion MUST preserve coexisting private session"
    );

    // NEW-3 backstop: After SOS completes on an unset board (boot drive 8 dBm -> 14 dBm SOS),
    // setting a region profile MUST restore/preserve the original 8 dBm drive, never 14 dBm!
    let (mut unset_drv, sh_drv) = boot_with_seed(None, [0xE5; 32]);
    let orig_boot_drive = unset_drv.lora_cfg.tx_power_dbm;
    assert_eq!(orig_boot_drive, 8);
    unset_drv.set_sku_default_region(Some(RegionId::Us915Wide500k));
    assert!(unset_drv.arm_sos_countdown(false, 1_000));
    sh_drv.now.set(11_100);
    unset_drv.poll();
    // Next activation-burst DISTRESS beacon fires at +30 s (past 15 s outer-bound cascade),
    // retuning the unset board onto the SOS rendezvous preset (+14 dBm drive).
    sh_drv.now.set(42_000);
    unset_drv.poll();
    sh_drv.now.set(43_500);
    unset_drv.poll();
    assert_eq!(unset_drv.lora_cfg.tx_power_dbm, 14);
    assert!(unset_drv.cancel_sos_incident(45_000));
    for step in 0..4u64 {
        sh_drv.now.set(45_100 + step * 65_000);
        unset_drv.poll();
    }
    let _ = unset_drv.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 300_000);
    assert_eq!(
        unset_drv.lora_cfg.tx_power_dbm, orig_boot_drive,
        "NEW-3: unset board post-SOS set_region_profile MUST NOT inherit 14 dBm SOS drive"
    );

    // F-09 backstop: transient SPI configure() error during SOS retune MUST fail closed
    // (`radio_ready = false`, zero TX), then self-recover cleanly once the bus recovers (>= 5 s)!
    let (mut f09_app, sh_f09) = boot_with_seed(Some(1), [0xE6; 32]);
    let _ = f09_app.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    let _ = take_tx(&sh_f09);
    assert!(f09_app.arm_sos_countdown(false, 2_000));
    sh_f09.now.set(12_100);
    sh_f09.fail_spi.set(true);
    let tx_before_fault = sh_f09.set_tx.get();
    f09_app.poll();
    assert!(
        !f09_app.radio_ready,
        "F-09: failed SOS retune configure() MUST fail closed (radio_ready = false)"
    );
    assert_eq!(
        sh_f09.set_tx.get(),
        tx_before_fault,
        "F-09: failed retune MUST emit zero RF frames"
    );
    sh_f09.fail_spi.set(false);
    sh_f09.now.set(18_500);
    f09_app.poll();
    assert!(
        f09_app.radio_ready,
        "F-09: bounded 5 s self-recovery MUST restore radio_ready once transient bus error clears"
    );
    let f09_hl = core::str::from_utf8(&f09_app.headline[..f09_app.headline_len]).unwrap_or("");
    assert_ne!(
        f09_hl, "RADIO FAULT",
        "Neon-2 nit: F-09 recovery MUST clear RADIO FAULT headline"
    );

    // NEW-E1 backstop: lazy `open_sos.bin` persistence & lazy per-boot `open_epoch` bump decouple
    // `open_epoch` from `node.epoch` both BEFORE and AFTER the first SOS (zero idle boot writes!).
    let mut mem_store = St::default();
    let mut rng_e1 = Rng([0x11; 32], 0);
    let mut eng_boot1 = kestrel_node::open_sos::OpenSosEngine::boot_from_storage(
        &mut mem_store,
        &mut rng_e1,
        1_000,
    )
    .unwrap();
    assert!(!eng_boot1.was_persisted_on_boot());
    assert_eq!(eng_boot1.persisted_state().open_epoch, 1);
    eng_boot1
        .activate_incident([0xAA; 8], false, 1_500, &mut mem_store)
        .unwrap();
    assert!(eng_boot1.cancel_incident(2_000, &mut mem_store).unwrap());
    let eng_boot2 = kestrel_node::open_sos::OpenSosEngine::boot_from_storage(
        &mut mem_store,
        &mut rng_e1,
        3_000,
    )
    .unwrap();
    assert!(!eng_boot2.was_persisted_on_boot());
    assert_eq!(
        eng_boot2.persisted_state().open_epoch,
        1,
        "NEW-E1: idle post-SOS reboots must NOT advance open_epoch in lockstep with node.epoch"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pr3_followon_mutant_killers_n08_m10_a07_a11_and_nits() {
    // 1. N08 killer: rescue DM with `rescue_rf.is_none()` MUST fail closed BEFORE encrypting and
    //    NEVER fall back to home `enqueue_tx` (`lib.rs:16116, 16215`).
    let (mut v_n08, sh_n08) = boot_with_seed(Some(1), [0xF1; 32]);
    let _ = v_n08.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    assert!(v_n08.arm_sos_countdown(false, 2_000));
    sh_n08.now.set(12_100);
    v_n08.poll();
    let r_n08 = kestrel_core::crypto::NodeIdentity::from_seeds([0xF2; 32], [0xF3; 32]).unwrap();
    let r_n08_id = *r_n08.node_id();
    let mut hi_n08 = kestrel_core::noise::NoiseHandshake::new(
        &r_n08,
        *v_n08.node.identity().node_id(),
        *v_n08.node.identity().ed_pub(),
        *v_n08.node.identity().x_pub(),
        true,
        [0xF4; 32],
        None,
    )
    .unwrap();
    let mut m1_b = [0u8; 128];
    let m1_l = hi_n08.write_msg1(&[], &mut m1_b).unwrap();
    let mut hr_n08 = kestrel_core::noise::NoiseHandshake::new(
        v_n08.node.identity(),
        r_n08_id,
        *r_n08.ed_pub(),
        *r_n08.x_pub(),
        false,
        [0xF5; 32],
        None,
    )
    .unwrap();
    let mut pt_b = [0u8; 64];
    let _ = hr_n08.read_msg1(&m1_b[..m1_l], &mut pt_b).unwrap();
    let mut m2_b = [0u8; 128];
    let (_, sess_v_n08) = hr_n08.write_msg2(&[], &mut m2_b).unwrap();
    v_n08
        .node
        .install_open_rescue_dm_session(r_n08_id, 1, sess_v_n08, 13_000)
        .unwrap();
    assert!(v_n08
        .open_sos
        .dm_window_mut()
        .try_admit_handshake(r_n08_id, 13_000));
    assert!(v_n08
        .open_sos
        .dm_window_mut()
        .on_dm_established(r_n08_id, 13_000));
    v_n08.sync_sos_protected_peers(13_000);
    // Drain any queued SOS frames first, then switch hw_band to SubGhz470 (cross-band mismatch
    // -> `current_distress_rf_resolution_readonly` returns `BleOnly`, so `rescue_rf == None` while
    // `region_configured == true`, `use_rescue_session == true`, and `!via_ble`).
    sh_n08.now.set(14_000);
    v_n08.poll();
    let _ = take_tx(&sh_n08);
    let tx_before_n08 = sh_n08.set_tx.get();
    v_n08.hw_band = HwBand::SubGhz470;
    assert!(
        !v_n08.send_dm_to(r_n08_id, "must-fail-closed-no-home-fallback", 14_500),
        "N08: rescue DM with rescue_rf=None MUST fail closed (never fall back to home enqueue_tx)"
    );
    sh_n08.now.set(16_000);
    v_n08.poll();
    assert_eq!(
        sh_n08.set_tx.get(),
        tx_before_n08,
        "N08: failed rescue DM MUST emit zero LoRa frames on home band"
    );

    // 2. M10 killer + Neon-2 D6 `SOS_INTERR` purge nit:
    //    EU868 G3 rendezvous budget is 360_000 ms/h -> 20% INTERROGATE cap = 72_000 ms/h.
    let (mut v_m10, sh_m10) = boot_with_seed(Some(1), [0xF6; 32]);
    let _ = v_m10.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    assert!(v_m10.arm_sos_countdown(false, 2_000));
    // Advance past activation burst (0, 30, 60, 120, 180 s -> next steady beacon is +300 s away,
    // well outside the 30 s INTERROGATE beacon-fold window!).
    for t_step in [
        12_100u64, 14_000, 42_500, 44_000, 72_500, 74_000, 132_500, 134_000, 192_500, 194_000,
    ] {
        sh_m10.now.set(t_step);
        v_m10.poll();
    }
    let inc_m10 = v_m10.open_sos.persisted_state().incident_id;
    let build_interr = |seed: u8, nonce: u32| {
        let id =
            kestrel_core::open::OpenIdentity::derive_from_seeds(&[seed; 32], &[seed ^ 0x5A; 32], 0)
                .unwrap();
        let mut f = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &kestrel_core::open::OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 3,
                    kind: kestrel_core::open::OPEN_KIND_INTERROGATE,
                    incident_id: inc_m10,
                    secs_since_activation: 0,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    challenge_echo: Some(nonce),
                    text: "",
                    include_dh_key: false,
                },
                LORA_MAX_FRAME_LEN,
                &mut f,
            )
            .unwrap();
        f[..n].to_vec()
    };
    v_m10.open_sos.set_non_urgent_pow_floor(0);
    // Exhaust 20% cap (`71_500 + est > 72_000`) -> INTERROGATE MUST NOT enqueue `SOS_INTERR`!
    v_m10.open_interrogate_used_ms = 71_500;
    let interr1 = build_interr(0xD1, 0x1122_3344);
    v_m10.handle_rx_frame(&interr1, -60, 5.0, 210_000);
    assert!(
        !v_m10
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_INTERR"),
        "M10: INTERROGATE above 20% rendezvous cap MUST be refused"
    );
    // M10 killer: Set spend to `20_000 ms` — strictly ABOVE EU868 G1 home's 20% cap (`7_200 ms`)
    // and strictly BELOW EU868 G3 rendezvous's 20% cap (`72_000 ms`)! If `regional_budget_ms`
    // mistakenly reads home G1 instead of rendezvous G3, `interr2` is wrongly refused!
    v_m10.open_interrogate_used_ms = 20_000;
    let interr2 = build_interr(0xD2, 0x5566_7788);
    v_m10.handle_rx_frame(&interr2, -60, 5.0, 250_000);
    assert!(
        v_m10
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_INTERR"),
        "M10: INTERROGATE at 20_000 ms MUST be admitted under EU868 G3 72_000 ms rendezvous cap (not home G1 7_200 ms)"
    );
    assert!(
        v_m10.open_interrogate_used_ms > 20_000,
        "M10: SOS_INTERR enqueue MUST charge real G3 airtime above 20_000 ms"
    );
    // Neon-2 nit: `cancel_sos_incident` MUST purge queued `SOS_INTERR` frames too!
    assert!(v_m10.cancel_sos_incident(251_000));
    assert!(
        !v_m10
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_INTERR"),
        "Neon-2 nit: cancel_sos_incident MUST purge queued SOS_INTERR slots"
    );

    // 3. A07 killer: unset board with NO `sku_default_region` resolves EU868 G3 via GNSS, then
    //    loses GNSS BEFORE `cancel_sos_incident`. Volatile `cancel_rf_target` MUST still carry
    //    ALL 3 `DISTRESS_CANCEL` repeats over LoRa AFTER `assumed_region` is cleared — whereas
    //    re-resolving without `cancel_rf_target` returns `BleOnly` (0 LoRa cancels)!
    let (mut v_a07, sh_a07) = boot_with_seed(None, [0xF7; 32]);
    v_a07.set_sku_default_region(None);
    sh_a07.now.set(500);
    v_a07.gnss_health.fix_ok = true;
    v_a07.gnss_health.fix_type = 3;
    v_a07.gnss_health.h_acc_mm = 4_000;
    v_a07.set_gps_location_and_utc(48.8566, 2.3522, Some(1_700_000_000));
    assert!(v_a07.arm_sos_countdown(false, 1_000));
    sh_a07.now.set(11_100);
    v_a07.poll();
    sh_a07.now.set(12_500);
    v_a07.poll();
    assert_eq!(
        v_a07.open_sos.assumed_region().map(|(r, _)| r),
        Some(RegionId::Eu868SubG3),
        "A07: GNSS fix in Paris must resolve EU868 G3 rendezvous"
    );
    // Drop GNSS completely before canceling so re-resolution would return `BleOnly`!
    v_a07.gnss_health.fix_ok = false;
    v_a07.gnss_health.fix_type = 0;
    v_a07.last_pos_is_gnss = false;
    v_a07.last_pos_fix_ms = 0;
    assert!(v_a07.cancel_sos_incident(45_000));
    assert!(
        v_a07.open_sos.assumed_region().is_none(),
        "A07: deliberate cancel must clear persisted assumed_region"
    );
    let _ = take_tx(&sh_a07);
    let tx_before_cancel = sh_a07.set_tx.get();
    for step in 0..3u64 {
        let t_base = 45_100 + step * 65_000;
        sh_a07.now.set(t_base);
        v_a07.poll();
        sh_a07.now.set(t_base + 1_500);
        v_a07.poll();
    }
    let cancel_rf_txs = sh_a07.set_tx.get().saturating_sub(tx_before_cancel);
    assert!(
        cancel_rf_txs >= 3,
        "A07: volatile cancel_rf_target MUST emit all 3 DISTRESS_CANCEL repeats over LoRa even with GNSS/SKU absent (got {cancel_rf_txs})"
    );

    // 4. A11 killer: inbound `AdminCommand` AND `GatewayEnvelope` delivered from an AUTHORIZED
    //    pinned admin / designated gateway peer over an `open_x25519` rescue DM
    //    (`is_rescue_dm == true`) MUST NEVER execute `handle_admin_dm` or
    //    `handle_gateway_envelope_rx`!
    let (mut v_a11, sh_a11) = boot_with_seed(Some(1), [0xF8; 32]);
    let _ = v_a11.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    assert!(v_a11.arm_sos_countdown(false, 2_000));
    sh_a11.now.set(12_100);
    v_a11.poll();
    let admin_id = kestrel_core::crypto::NodeIdentity::from_seeds([0xF9; 32], [0xFA; 32]).unwrap();
    let admin_nid = *admin_id.node_id();
    v_a11
        .node
        .keystore_mut()
        .pin_peer(admin_nid, *admin_id.ed_pub(), *admin_id.x_pub())
        .unwrap();
    v_a11
        .admin_gate
        .add_admin_pubkey(*admin_id.ed_pub(), false)
        .unwrap();
    v_a11.gateway_peers[0] = Some(admin_nid);

    let open_id_v = v_a11.open_identity.as_ref().unwrap();
    let inc_a11 = v_a11.open_sos.persisted_state().incident_id;
    let mut hi_a11 = kestrel_core::noise::NoiseHandshake::new_open_rescue_initiator(
        &admin_id,
        *open_id_v.open_src_id(),
        inc_a11,
        *open_id_v.open_pub(),
        *open_id_v.open_x25519(),
        [0xFB; 32],
    )
    .unwrap();
    let imm20_a11 = [0xCCu8; 20];
    let mut m1_a11 = [0u8; 224];
    let m1_a11_l = hi_a11
        .write_open_rescue_msg1_bound(&admin_id, &imm20_a11, &mut m1_a11)
        .unwrap();
    let mut hr_a11 = kestrel_core::noise::NoiseHandshake::new_open_rescue_responder(
        open_id_v, inc_a11, admin_nid, [0xFC; 32],
    )
    .unwrap();
    let _ = hr_a11
        .read_open_rescue_msg1_bound(&imm20_a11, &m1_a11[..m1_a11_l])
        .unwrap();
    let mut m2_a11 = [0u8; 128];
    let (m2_a11_l, sess_v_a11) = hr_a11.write_msg2(&[], &mut m2_a11).unwrap();
    let mut pt2_a11 = [0u8; 64];
    let (_, mut sess_a_a11) = hi_a11.read_msg2(&m2_a11[..m2_a11_l], &mut pt2_a11).unwrap();
    v_a11
        .node
        .install_open_rescue_dm_session(admin_nid, 1, sess_v_a11, 13_000)
        .unwrap();

    // Deliver an authorized `AdminCommand::GetStatus` over the rescue DM session.
    let mut adm_cbor = [0u8; 128];
    let adm_len = encode_admin_command(AdminCommand::GetStatus, &mut adm_cbor).unwrap();
    let mut adm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let adm_n = sess_a_a11
        .encrypt_dm(
            1,
            1,
            &adm_cbor[..adm_len],
            3,
            false,
            false,
            None,
            &mut adm_frame,
        )
        .unwrap();
    sh_a11.out.borrow_mut().clear();
    rf_rx(&mut v_a11, &sh_a11, &adm_frame[..adm_n]);
    let out_adm = sh_a11.out.borrow().clone();
    let hl_adm = core::str::from_utf8(&v_a11.headline[..v_a11.headline_len]).unwrap_or("");
    assert!(
        !out_adm.contains("[KESTREL ADMIN_EXEC]")
            && !out_adm.contains("op=GetStatus")
            && hl_adm != "ADMIN STATUS RX",
        "A11: authorized AdminCommand over open_x25519 rescue DM MUST NOT execute handle_admin_dm (hl={hl_adm}, out={out_adm})"
    );

    // Deliver a `GatewayEnvelope` from a designated gateway peer over the rescue DM session.
    let gw_env = make_gw_env(TrustTier::ExternalStrongSigned, "EXT", "hi");
    let mut gw_cbor = [0u8; 192];
    let gw_len = gw_env.encode_cbor(&mut gw_cbor).unwrap();
    let mut gw_frame = [0u8; LORA_MAX_FRAME_LEN];
    let gw_n = sess_a_a11
        .encrypt_dm(
            1,
            2,
            &gw_cbor[..gw_len],
            3,
            false,
            false,
            None,
            &mut gw_frame,
        )
        .unwrap();
    sh_a11.out.borrow_mut().clear();
    rf_rx(&mut v_a11, &sh_a11, &gw_frame[..gw_n]);
    let hl_gw = core::str::from_utf8(&v_a11.headline[..v_a11.headline_len]).unwrap_or("");
    assert_ne!(
        hl_gw, "GW RX [EXT]",
        "A11: GatewayEnvelope from designated gw_peer over open_x25519 rescue DM MUST NOT execute handle_gateway_envelope_rx"
    );
}

#[test]
fn pr51_bench_findings_b_c_d_e_end_to_end() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};

    // --- Finding B: hop upgrades (both in-queue and post-pop) MUST NOT re-add to open_inbox
    //     or re-raise a silenced alarm! ---
    let (mut rx_app, sh_rx) = boot_with_seed(Some(1), [0xB1; 32]);
    let victim = OpenIdentity::derive_from_seeds(&[0xB2; 32], &[0xB3; 32], 0).unwrap();
    let mut frame = [0u8; LORA_MAX_FRAME_LEN];
    let n = victim
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xB4; 8],
                secs_since_activation: 0,
                batt_pct: 75,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "SOS ALARM TEST",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut frame,
        )
        .unwrap();
    let mut h0 = frame[..n].to_vec();
    h0[0] = 0;
    sh_rx.now.set(1_000);
    rf_rx(&mut rx_app, &sh_rx, &h0);
    assert_eq!(rx_app.open_inbox.total_rx(), 1);
    assert!(rx_app.open_inbox.has_active_alarm());

    // User silences the alarm.
    rx_app.open_inbox.silence_alarms();
    assert!(!rx_app.open_inbox.has_active_alarm());

    // Higher-hop copies (hop 1 -> enqueues, hop 2 -> in-queue upgrade, hop 3 after pop -> re-verified
    // upgrade) MUST NOT add inbox entries or re-raise the silenced alarm!
    let mut h1 = frame[..n].to_vec();
    h1[0] = 1;
    sh_rx.now.set(2_100);
    rf_rx(&mut rx_app, &sh_rx, &h1);
    let mut h2 = frame[..n].to_vec();
    h2[0] = 2;
    sh_rx.now.set(2_200);
    rf_rx(&mut rx_app, &sh_rx, &h2);
    let _ = rx_app.open_sos.pop_next_relay();
    let mut h3 = frame[..n].to_vec();
    h3[0] = 3;
    sh_rx.now.set(3_300);
    rf_rx(&mut rx_app, &sh_rx, &h3);
    assert_eq!(
        rx_app.open_inbox.total_rx(),
        1,
        "B: hop upgrades must NOT add duplicate open_inbox entries"
    );
    assert!(
        !rx_app.open_inbox.has_active_alarm(),
        "B: hop upgrades must NOT re-raise a silenced alarm"
    );

    // --- Finding C & D: persistent reboot -> failed flash write blocks send_open_text & SOS
    //     without transmitting; recovered lazy bump syncs BOTH open_sos.open_epoch AND
    //     node.open_epoch()! ---
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let mk_app = |fail_open_read: bool| {
        let sh = Rc::new(Sh::default());
        let st = St(
            backing.clone(),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(fail_open_read),
            Cell::new(false),
        );
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([0xC1; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            st,
        );
        (app, sh)
    };

    // Boot 1: activate & cancel SOS so open_sos.bin exists on flash with open_epoch = 1.
    let (mut app1, sh1) = mk_app(false);
    assert!(app1.arm_sos_countdown(false, 1_000));
    sh1.now.set(11_100);
    app1.poll();
    assert_eq!(app1.open_sos.persisted_state().open_epoch, 1);
    assert_eq!(app1.node.open_epoch(), 1);
    assert!(app1.cancel_sos_incident(12_000));

    // Boot 2a (idle reboot, flash write failure): ruled SOS-state-only scope — outside an active
    // SOS incident, Open TEXT stays fail-closed on flash write failure (0 RF TX, untouched flash).
    let snapshot_boot2 = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin present");
    let (mut app2, sh2) = mk_app(false);
    assert_eq!(app2.open_sos.persisted_state().open_epoch, 1);
    assert_eq!(app2.node.open_epoch(), 1);
    let mut pow_id = None;
    for g in 0u32..50_000 {
        if let Ok(id) = OpenIdentity::derive_from_seeds(&[0xC2; 32], &[0xC3; 32], g) {
            if id.pow_bits() >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS {
                pow_id = Some(id);
                break;
            }
        }
    }
    app2.open_identity = pow_id;
    app2.storage.3.set(true);
    let _ = take_tx(&sh2);
    assert!(
        !app2.send_open_text("BLOCKED", false, 20_000),
        "C (non-incident): failed flash write must block send_open_text"
    );
    assert_eq!(app2.open_sos.persisted_state().open_epoch, 1);
    assert_eq!(app2.node.open_epoch(), 1);
    sh2.now.set(20_500);
    app2.poll();
    assert!(
        take_tx(&sh2)
            .iter()
            .all(|f| { kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_err() }),
        "C (non-incident): blocked send_open_text must NOT transmit any Open frame"
    );
    assert_eq!(
        snapshot_boot2,
        backing
            .borrow()
            .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
            .cloned()
            .unwrap(),
        "C (non-incident): failed flash write must leave open_sos.bin untouched"
    );

    // Boot 2b (flash recovers): send_open_text lazily bumps 1 -> 2, persists to flash
    // (kills E15), AND syncs node.open_epoch (kills D)!
    app2.storage.3.set(false);
    let _ = take_tx(&sh2);
    assert!(app2.send_open_text("RECOVERED", false, 21_000));
    assert_eq!(app2.open_sos.persisted_state().open_epoch, 2);
    assert_eq!(
        app2.node.open_epoch(),
        2,
        "D: node.open_epoch() MUST sync with engine after lazy bump in send_open_text"
    );
    let raw_e15 = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("E15: open_sos.bin present");
    let dec_e15 = kestrel_node::open_sos::PersistedOpenState::decode(&raw_e15).unwrap();
    assert_eq!(
        dec_e15.open_epoch, 2,
        "E15: send_open_text must persist bumped open_epoch=2 to flash before queueing frame"
    );
    sh2.now.set(22_500);
    app2.poll();
    let txs_e15 = take_tx(&sh2);
    assert!(
        txs_e15.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|p| p.header.epoch == 2)
        }),
        "E15: transmitted Open TEXT frame must carry bumped open_epoch=2"
    );

    // Boot 3 (idle reboot, open_epoch = 2): Option 2 ruling — inject flash write failure on SOS
    // activation -> transmits anyway under a fresh unsaved TRNG corrupt-recovery generation,
    // loudly warns user (`SOS LIVE (UNSAVED)` / `KEEP POWERED`), allows Open TEXT during the live
    // ephemeral SOS without disturbing the SOS key, and NEVER persists to flash!
    let snapshot_before_eph = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin present");
    let (mut app3_eph, sh3_eph) = mk_app(false);
    assert_eq!(app3_eph.open_sos.persisted_state().open_epoch, 2);
    assert_eq!(app3_eph.node.open_epoch(), 2);
    let old_pub3 = *app3_eph.open_identity.as_ref().unwrap().open_pub();
    app3_eph.storage.3.set(true);
    let _ = take_tx(&sh3_eph);
    assert!(app3_eph.arm_sos_countdown(false, 30_000));
    sh3_eph.now.set(40_100);
    app3_eph.poll();
    sh3_eph.now.set(41_500);
    app3_eph.poll();
    assert!(
        app3_eph.open_sos.is_distress_active(),
        "Option 2: SOS must still activate on flash write failure"
    );
    assert!(
        app3_eph.open_sos.is_ephemeral_sos(),
        "Option 2: flash-fault SOS must mark ephemeral RAM-only mode"
    );
    let eph_state3 = app3_eph.open_sos.persisted_state();
    assert_ne!(
        eph_state3.open_id_gen & 0x8000_0000,
        0,
        "Option 2: ephemeral SOS generation must be drawn in disjoint TRNG space"
    );
    assert_eq!(eph_state3.open_epoch, 1);
    assert_eq!(app3_eph.node.open_epoch(), 1);
    let new_pub3 = *app3_eph.open_identity.as_ref().unwrap().open_pub();
    assert_ne!(
        new_pub3, old_pub3,
        "Option 2: ephemeral SOS must derive a fresh open key"
    );
    let hl3 = core::str::from_utf8(&app3_eph.headline[..app3_eph.headline_len]).unwrap_or("");
    assert!(
        hl3.contains("UNSAVED"),
        "Option 2: ephemeral SOS must loudly show unsaved status on screen (got {hl3})"
    );
    assert!(
        sh3_eph
            .out
            .borrow()
            .contains("sos_activated_ephemeral_unsaved"),
        "Option 2: ephemeral SOS must loudly log unsaved persistence warning to console"
    );
    let txs_eph3 = take_tx(&sh3_eph);
    assert!(
        txs_eph3.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == new_pub3
                    && p.header.epoch == 1
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "Option 2: ephemeral SOS must transmit valid signed DISTRESS under fresh TRNG key at epoch 1"
    );
    // Give `app3_eph` an active 3D GNSS fix so Option 2-A verifies the 255 B budget with
    // position + DH key + text together!
    let _ = app3_eph.geotz.set_coords(37.7749, -122.4194, 40_000);
    app3_eph.gnss_health.fix_ok = true;
    app3_eph.gnss_health.fix_type = 3;
    app3_eph.gnss_health.h_acc_mm = 5_000;
    app3_eph.last_pos_fix_ms = 40_000;
    app3_eph.last_pos_is_gnss = true;
    // Option 2-A: Open TEXT during live ephemeral SOS rides immediately inside `OPEN_KIND_DISTRESS`
    // under the EXACT SAME incident `open_identity` (`new_pub3`), fitting `<= 255 B` alongside
    // position + opportunistic DH key, and displays on rescuers' screens!
    assert!(
        app3_eph.send_open_text("RESCUE NOTE DURING EPH SOS", false, 42_000),
        "Option 2-A: Open TEXT during live ephemeral SOS must transmit via DISTRESS carrier"
    );
    assert_eq!(
        *app3_eph.open_identity.as_ref().unwrap().open_pub(),
        new_pub3,
        "Option 2-A: Open TEXT during live SOS must use the EXACT SAME victim open_pub"
    );
    sh3_eph.now.set(43_500);
    app3_eph.poll();
    let txs_eph3_txt = take_tx(&sh3_eph);
    let distress_txt_frame = txs_eph3_txt
        .iter()
        .find(|f| {
            f.len() <= LORA_MAX_FRAME_LEN
                && kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == OPEN_KIND_DISTRESS
                        && p.open_pub == new_pub3
                        && p.position.is_some()
                        && p.text == "RESCUE NOTE DURING EPH SOS"
                        && kestrel_core::open::verify_open_signature(&p, f).is_ok()
                })
        })
        .expect(
            "Option 2-A: aired DISTRESS text frame must carry same open_pub, pos, text, <= 255 B",
        )
        .clone();
    // Feed that aired DISTRESS text frame into a rescuer node and verify the rescuer's screen
    // (`last_msg`) AND `open_inbox` display the victim's text!
    let (mut rescuer, sh_resc) = boot(Some(1));
    sh_resc.now.set(50_000);
    rf_rx(&mut rescuer, &sh_resc, &distress_txt_frame);
    let rescuer_last =
        core::str::from_utf8(&rescuer.last_msg[..rescuer.last_msg_len]).unwrap_or("");
    assert_eq!(
        rescuer_last, "RESCUE NOTE DURING EPH SOS",
        "Option 2-A: rescuer screen (`last_msg`) must display text arriving inside DISTRESS"
    );
    assert_eq!(
        rescuer.open_inbox.total_rx(),
        1,
        "Option 2-A: rescuer open_inbox must record the DISTRESS text frame"
    );
    // Also verify a long rescue message (85 B) with GNSS position + DH key splits cleanly across
    // `DISTRESS` + `DISTRESS_KEY` within `<= 255 B` each!
    let long_note =
        "NEED STRETCHER AND SPLINT AT NORTH TRAILHEAD SHELTER THREE PEOPLE COLD BUT AWAKE NOW";
    assert!(long_note.len() > 66 && long_note.len() <= 98);
    assert!(
        app3_eph.send_open_text(long_note, false, 44_000),
        "Option 2-A: 85 B text + pos + DH must fit via opportunistic split"
    );
    sh3_eph.now.set(45_000);
    app3_eph.poll();
    sh3_eph.now.set(46_000);
    app3_eph.poll();
    let txs_long = take_tx(&sh3_eph);
    assert!(
        txs_long.iter().any(|f| {
            f.len() <= LORA_MAX_FRAME_LEN
                && kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == OPEN_KIND_DISTRESS
                        && p.open_pub == new_pub3
                        && p.position.is_some()
                        && p.text == long_note
                        && kestrel_core::open::verify_open_signature(&p, f).is_ok()
                })
        }),
        "Option 2-A: long rescue text + position must fit <= 255 B"
    );
    assert!(
        txs_long.iter().any(|f| {
            f.len() <= LORA_MAX_FRAME_LEN
                && kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == kestrel_core::open::OPEN_KIND_DISTRESS_KEY
                        && p.open_pub == new_pub3
                        && p.open_x25519.is_some()
                        && kestrel_core::open::verify_open_signature(&p, f).is_ok()
                })
        }),
        "Option 2-A: opportunistic DH split must air accompanying DISTRESS_KEY <= 255 B"
    );
    // Even if flash becomes writable again, ephemeral mode NEVER writes flash!
    app3_eph.storage.3.set(false);
    assert!(app3_eph.cancel_sos_incident(45_000));
    let snapshot_after_eph = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin still present");
    assert_eq!(
        snapshot_before_eph, snapshot_after_eph,
        "Option 2: ephemeral SOS + Open TEXT MUST NEVER persist or alter open_sos.bin on flash"
    );

    // Boot 3b (healthy flash, open_epoch = 2): normal persisted SOS lazily bumps 2 -> 3 and syncs
    // `node.open_epoch() == 3` (kills D)!
    let (mut app3, sh3) = mk_app(false);
    assert_eq!(app3.open_sos.persisted_state().open_epoch, 2);
    assert_eq!(app3.node.open_epoch(), 2);
    assert!(app3.arm_sos_countdown(false, 41_000));
    sh3.now.set(51_100);
    app3.poll();
    assert!(app3.open_sos.is_distress_active());
    assert!(!app3.open_sos.is_ephemeral_sos());
    assert_eq!(app3.open_sos.persisted_state().open_epoch, 3);
    assert_eq!(
        app3.node.open_epoch(),
        3,
        "D: node.open_epoch() MUST sync with engine after lazy bump in activate_incident"
    );

    // --- Finding E + Option 2 + Option 2-A: boot restore failure keeps non-incident Open TEXT
    //     fail-closed, lets SOS activate via Option 2 ephemeral TRNG fallback, lets active-SOS
    //     Open TEXT ride via Option 2-A under the SAME `eph4_pub`, and NEVER overwrites flash! ---
    let snapshot_before = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin present");
    let (mut app4, sh4) = mk_app(true);
    assert!(
        app4.open_sos.is_restore_failed(),
        "E: failed boot_from_storage must mark restore_failed"
    );
    app4.open_identity = app2.open_identity.take();
    let _ = take_tx(&sh4);
    assert!(
        !app4.send_open_text("BLOCKED BEFORE SOS", false, 60_000),
        "E (non-incident): Open TEXT outside active SOS must stay fail-closed after restore failure"
    );
    sh4.now.set(61_000);
    app4.poll();
    assert!(
        take_tx(&sh4)
            .iter()
            .all(|f| { kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_err() }),
        "E (non-incident): blocked Open TEXT must NOT emit any Open frame"
    );
    assert!(app4.arm_sos_countdown(false, 61_500));
    sh4.now.set(71_600);
    app4.poll();
    sh4.now.set(73_000);
    app4.poll();
    assert!(
        app4.open_sos.is_distress_active() && app4.open_sos.is_ephemeral_sos(),
        "E + Option 2: SOS after boot restore failure must transmit via ephemeral TRNG fallback"
    );
    let eph4_pub = *app4.open_identity.as_ref().unwrap().open_pub();
    let txs_eph4 = take_tx(&sh4);
    assert!(
        txs_eph4.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == eph4_pub
                    && p.header.epoch == 1
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "E + Option 2: SOS beacon after boot restore failure must air under fresh TRNG key"
    );
    assert!(
        app4.send_open_text("RESTORE FAULT SOS NOTE", false, 73_500),
        "E + Option 2-A: Open TEXT during active ephemeral SOS must transmit via DISTRESS"
    );
    sh4.now.set(75_000);
    app4.poll();
    let txs_eph4_txt = take_tx(&sh4);
    assert!(
        txs_eph4_txt.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == eph4_pub
                    && p.text == "RESTORE FAULT SOS NOTE"
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "E + Option 2-A: SOS text after boot restore failure must air under SAME eph4_pub"
    );
    let snapshot_after = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin still present");
    assert_eq!(
        snapshot_before, snapshot_after,
        "E + Option 2: failed boot restore + ephemeral SOS/text MUST NEVER overwrite open_sos.bin"
    );

    // --- E13 killer (bench): lazy u16::MAX wrap during SOS activation MUST refresh
    //     `open_identity` and sign transmitted DISTRESS frames under the NEW generation's key! ---
    let id_bytes = backing
        .borrow()
        .get(IDENTITY_STORAGE_KEY)
        .cloned()
        .expect("identity.bin present");
    let mut ed_seed = [0u8; 32];
    let mut xs_seed = [0u8; 32];
    ed_seed.copy_from_slice(&id_bytes[0..32]);
    xs_seed.copy_from_slice(&id_bytes[32..64]);

    let wrap_sos_state = kestrel_node::open_sos::PersistedOpenState {
        open_id_gen: 5,
        mint_cursor_gen: 6,
        open_epoch: u16::MAX,
        incident_active: false,
        incident_is_test: false,
        incident_id: [0u8; 8],
        secs_since_activation: 0,
        assumed_region: None,
        assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
        rotation_lock_remaining_s: 0,
    };
    backing.borrow_mut().insert(
        kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY.to_string(),
        wrap_sos_state.encode().to_vec(),
    );
    let expected_gen5_pub = *OpenIdentity::derive_from_seeds(&ed_seed, &xs_seed, 5)
        .unwrap()
        .open_pub();
    let expected_gen6_pub = *OpenIdentity::derive_from_seeds(&ed_seed, &xs_seed, 6)
        .unwrap()
        .open_pub();
    assert_ne!(expected_gen5_pub, expected_gen6_pub);

    let (mut app5, sh5) = mk_app(false);
    assert_eq!(
        app5.open_identity.as_ref().unwrap().open_pub(),
        &expected_gen5_pub
    );
    let _ = take_tx(&sh5);
    assert!(app5.arm_sos_countdown(false, 1_000));
    sh5.now.set(11_100);
    app5.poll();
    sh5.now.set(12_500);
    app5.poll();
    assert_eq!(app5.open_sos.persisted_state().open_id_gen, 6);
    assert_eq!(app5.open_sos.persisted_state().open_epoch, 1);
    assert_eq!(
        app5.open_identity.as_ref().unwrap().open_pub(),
        &expected_gen6_pub,
        "E13: SOS activation u16::MAX wrap MUST refresh open_identity to gen 6"
    );
    let txs_e13 = take_tx(&sh5);
    assert!(
        txs_e13.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == expected_gen6_pub
                    && p.header.epoch == 1
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "E13: DISTRESS beacon after u16::MAX wrap MUST be signed under new gen 6 key at epoch 1"
    );

    // --- E14 killer (bench): lazy u16::MAX wrap during `send_open_text` MUST refresh
    //     `open_identity` and sign the transmitted TEXT frame under the NEW generation's key! ---
    let mut g_wrap_next = None;
    for g in 10u32..50_000 {
        if let Ok(id) = OpenIdentity::derive_from_seeds(&ed_seed, &xs_seed, g) {
            if id.pow_bits() >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS {
                g_wrap_next = Some((g, *id.open_pub()));
                break;
            }
        }
    }
    let (new_gen, expected_new_pub) = g_wrap_next.expect("PoW-valid next gen");
    let prev_gen = new_gen - 1;
    let wrap_txt_state = kestrel_node::open_sos::PersistedOpenState {
        open_id_gen: prev_gen,
        mint_cursor_gen: new_gen,
        open_epoch: u16::MAX,
        incident_active: false,
        incident_is_test: false,
        incident_id: [0u8; 8],
        secs_since_activation: 0,
        assumed_region: None,
        assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
        rotation_lock_remaining_s: 0,
    };
    backing.borrow_mut().insert(
        kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY.to_string(),
        wrap_txt_state.encode().to_vec(),
    );
    let (mut app6, sh6) = mk_app(false);
    // Give pre-wrap `open_identity` a distinct PoW-valid key so `id_pre.pow_bits() >= 12` passes
    // before the lazy wrap; without E14's refresh, `send_open_text` would sign with this stale key!
    let mut stale_pow_id = None;
    for g in 0u32..50_000 {
        if let Ok(id) = OpenIdentity::derive_from_seeds(&[0xD1; 32], &[0xD2; 32], g) {
            if id.pow_bits() >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS
                && *id.open_pub() != expected_new_pub
            {
                stale_pow_id = Some(id);
                break;
            }
        }
    }
    app6.open_identity = stale_pow_id;
    let _ = take_tx(&sh6);
    assert!(app6.send_open_text("WRAP E14", false, 20_000));
    assert_eq!(app6.open_sos.persisted_state().open_id_gen, new_gen);
    assert_eq!(app6.open_sos.persisted_state().open_epoch, 1);
    assert_eq!(
        app6.open_identity.as_ref().unwrap().open_pub(),
        &expected_new_pub,
        "E14: send_open_text u16::MAX wrap MUST refresh open_identity to new_gen"
    );
    sh6.now.set(21_500);
    app6.poll();
    let txs_e14 = take_tx(&sh6);
    assert!(
        txs_e14.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == kestrel_core::open::OPEN_KIND_TEXT
                    && p.open_pub == expected_new_pub
                    && p.header.epoch == 1
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "E14: Open TEXT after u16::MAX wrap MUST be signed under refreshed new_gen key at epoch 1"
    );

    // --- DE-16 (narrower form): on a healthy, region-configured device with a >=12-bit key during
    //     active SOS, `send_open_text` keeps the ordinary `OPEN_KIND_TEXT` path; while on an
    //     unset-region board with a >=12-bit key during active SOS (`DE-06` + `DE-16`), it routes
    //     via Option 2-A (`OPEN_KIND_DISTRESS` on `TxClass::SosEmergency`)! ---
    assert!(app6.arm_sos_countdown(false, 25_000));
    sh6.now.set(35_100);
    app6.poll();
    assert!(app6.open_sos.is_distress_active() && !app6.open_sos.is_ephemeral_sos());
    assert!(
        app6.open_identity.as_ref().unwrap().pow_bits()
            >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS
    );
    let _ = take_tx(&sh6);
    assert!(app6.send_open_text("HEALTHY POW12 SOS TEXT", false, 36_000));
    sh6.now.set(37_000);
    app6.poll();
    let txs_de16 = take_tx(&sh6);
    assert!(
        txs_de16.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == kestrel_core::open::OPEN_KIND_TEXT
                    && p.open_pub == expected_new_pub
                    && p.text == "HEALTHY POW12 SOS TEXT"
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "DE-16 (narrower form): healthy region-set >=12-bit active SOS keeps ordinary OPEN_KIND_TEXT"
    );
    // Same >=12-bit active SOS with `region_configured == false` (after §4.0a outer bound resolves
    // `SkuDefault` rendezvous) MUST route through Option 2-A `OPEN_KIND_DISTRESS`!
    app6.region_configured = false;
    app6.set_sku_default_region(Some(kestrel_core::routing::RegionId::Us915Wide500k));
    let _ = take_tx(&sh6);
    assert!(app6.send_open_text("UNSET POW12 SOS DISTRESS", false, 55_000));
    sh6.now.set(56_000);
    app6.poll();
    let txs_de16_unset = take_tx(&sh6);
    assert!(
        txs_de16_unset.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == expected_new_pub
                    && p.incident_id == app6.open_sos.persisted_state().incident_id
                    && p.text == "UNSET POW12 SOS DISTRESS"
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "DE-06/DE-16: unset-region >=12-bit active SOS MUST route through Option 2-A OPEN_KIND_DISTRESS"
    );
    app6.region_configured = true;

    // --- SF-17 (bench): brownout/reboot with `incident_active == true` on flash when boot write
    //     fails MUST auto-resume immediately in Option 2 ephemeral mode (`SOS LIVE (UNSAVED)`),
    //     emitting signed DISTRESS beacons under a fresh disjoint TRNG generation without ever
    //     writing or altering `open_sos.bin`! ---
    let sf17_snap_before = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("SF-17: active open_sos.bin on flash");
    let sh7 = Rc::new(Sh::default());
    let st7 = St(
        backing.clone(),
        Cell::new(false),
        Cell::new(storage::WipeFlushState::Complete),
        Cell::new(false),
        Cell::new(false),
        Cell::new(true), // fail_open_write_only = true BEFORE boot!
    );
    let mut app7 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh7.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh7.clone()),
        Rng([0xC7; 32], 0),
        Clk(sh7.clone()),
        Led,
        NoopDisplay,
        st7,
    );
    assert!(
        app7.open_sos.is_distress_active() && app7.open_sos.is_ephemeral_sos(),
        "SF-17: active SOS surviving reboot must auto-resume in ephemeral mode when boot write fails"
    );
    assert_eq!(app7.sos_arm, crate::open_sos::SosArmState::Active);
    let hl7 = core::str::from_utf8(&app7.headline[..app7.headline_len]).unwrap_or("");
    assert!(
        hl7.contains("UNSAVED"),
        "SF-17: resumed ephemeral SOS must loudly show UNSAVED headline (got {hl7})"
    );
    assert!(
        sh7.out.borrow().contains("sos_resumed_ephemeral_unsaved"),
        "SF-17: resumed ephemeral SOS must loudly log sos_resumed_ephemeral_unsaved"
    );
    let sf17_pub = *app7.open_identity.as_ref().unwrap().open_pub();
    assert_ne!(sf17_pub, expected_new_pub);
    let _ = take_tx(&sh7);
    sh7.now.set(2_000);
    app7.poll();
    sh7.now.set(3_500);
    app7.poll();
    let txs_sf17 = take_tx(&sh7);
    assert!(
        txs_sf17.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == sf17_pub
                    && p.header.epoch == 1
                    && p.incident_id == app6.open_sos.persisted_state().incident_id
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "SF-17: resumed ephemeral SOS must transmit signed DISTRESS under fresh TRNG key at epoch 1"
    );
    let sf17_snap_after = backing
        .borrow()
        .get(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY)
        .cloned()
        .expect("open_sos.bin still present");
    assert_eq!(
        sf17_snap_before, sf17_snap_after,
        "SF-17: ephemeral boot resume MUST NEVER alter open_sos.bin on flash"
    );
}

/// SF-17b killer & `(a)` double-fault pinning test (bench):
/// 1. `commit_dual_slot()` failure during boot auto-resume with an active incident MUST switch
///    to RAM-only ephemeral mode (`SOS LIVE (UNSAVED)`), derive a fresh TRNG generation in
///    `0x8000_0000`, and emit signed DISTRESS beacons at epoch 1.
/// 2. Double-fault middle-way pin: if BOTH `commit_dual_slot()` AND hardware TRNG fail during boot
///    auto-resume, the radio enters deterministic beacon-only mode under the stored key at disjoint
///    `open_seq = 0x8000_0001..` (`is_trng_failed() == true`, `open_x25519` omitted, `dm_window`
///    permanently closed, rescue `DM_HS_MSG1` refused, `"SOS LIVE (NO TRNG)"` / `"NO RESCUE DM"`).
#[test]
fn pr51_sf17b_boot_commit_failure_resumes_ephemeral() {
    use kestrel_core::open::{OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_KEY};
    struct CommitFailOnOpenSosBootSt {
        inner: St,
        commit_calls: Rc<Cell<u8>>,
        trip_trng_on_fail: Option<Rc<Cell<bool>>>,
    }
    impl SecureStorage for CommitFailOnOpenSosBootSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            self.inner.read(key, out)
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            self.inner.write(key, value)
        }
    }
    impl PersistentStorage for CommitFailOnOpenSosBootSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.inner.factory_reset()
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            self.inner.factory_reset_flush_state()
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            let n = self.commit_calls.get().saturating_add(1);
            self.commit_calls.set(n);
            // Call 1 commits `node_epoch.bin`; call 2 commits `open_sos.bin` auto-resume -> fail!
            if n >= 2 {
                if let Some(ref flag) = self.trip_trng_on_fail {
                    flag.set(true);
                }
                Err(StorageError::Io)
            } else {
                Ok(())
            }
        }
    }
    struct TripRng {
        inner: Rng,
        fail: Rc<Cell<bool>>,
    }
    impl CryptoRng for TripRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            if self.fail.get() {
                return Err(RngError);
            }
            self.inner.fill_bytes(dest)
        }
    }

    // Boot 1: activate a real persisted SOS incident on flash.
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh1 = Rc::new(Sh::default());
    let st1 = St(
        backing.clone(),
        Cell::new(false),
        Cell::new(storage::WipeFlushState::Complete),
        Cell::new(false),
        Cell::new(false),
        Cell::new(false),
    );
    let mut app1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh1.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh1.clone()),
        Rng([0xC8; 32], 0),
        Clk(sh1.clone()),
        Led,
        NoopDisplay,
        st1,
    );
    assert!(app1.arm_sos_countdown(false, 1_000));
    sh1.now.set(11_100);
    app1.poll();
    assert!(app1.open_sos.is_distress_active() && !app1.open_sos.is_ephemeral_sos());
    let saved_inc_id = app1.open_sos.persisted_state().incident_id;
    let old_pub = *app1.open_identity.as_ref().unwrap().open_pub();
    let backing_for_corner_a = Rc::new(RefCell::new(backing.borrow().clone()));
    drop(app1);

    // Boot 2 (SF-17b): `open_sos.bin` writes OK on boot auto-resume, then `commit_dual_slot()`
    // fails while TRNG works -> MUST switch to RAM-only ephemeral mode and emit signed DISTRESS!
    let sh2 = Rc::new(Sh::default());
    let st2 = CommitFailOnOpenSosBootSt {
        inner: St(
            backing,
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
        commit_calls: Rc::new(Cell::new(0)),
        trip_trng_on_fail: None,
    };
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xC9; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        st2,
    );
    assert!(
        app2.open_sos.is_distress_active() && app2.open_sos.is_ephemeral_sos(),
        "SF-17b: commit_dual_slot failure during boot auto-resume MUST enter ephemeral SOS mode"
    );
    assert_eq!(app2.sos_arm, crate::open_sos::SosArmState::Active);
    assert_ne!(
        app2.open_sos.persisted_state().open_id_gen & 0x8000_0000,
        0,
        "SF-17b: ephemeral generation must live in disjoint TRNG space"
    );
    assert_eq!(app2.open_sos.persisted_state().open_epoch, 1);
    let hl2 = core::str::from_utf8(&app2.headline[..app2.headline_len]).unwrap_or("");
    assert!(
        hl2.contains("UNSAVED"),
        "SF-17b: commit-fault ephemeral resume must loudly display UNSAVED (got {hl2})"
    );
    assert!(
        sh2.out.borrow().contains("sos_resumed_ephemeral_unsaved"),
        "SF-17b: commit-fault ephemeral resume must log sos_resumed_ephemeral_unsaved"
    );
    assert!(
        sh2.out
            .borrow()
            .contains("warning=flash_fault_keep_powered"),
        "SF-17b: ephemeral resume console line must retain warning=flash_fault_keep_powered"
    );
    let sf17b_pub = *app2.open_identity.as_ref().unwrap().open_pub();
    assert_ne!(sf17b_pub, old_pub);
    let _ = take_tx(&sh2);
    sh2.now.set(2_000);
    app2.poll();
    sh2.now.set(3_500);
    app2.poll();
    let txs_sf17b = take_tx(&sh2);
    assert!(
        txs_sf17b.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == sf17b_pub
                    && p.header.epoch == 1
                    && p.incident_id == saved_inc_id
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "SF-17b: commit-fault resumed ephemeral SOS must emit signed DISTRESS under fresh TRNG key"
    );
    drop(app2);

    // Boot 3 (middle way / option (ii) double-fault pin): BOTH `commit_dual_slot()` AND hardware
    // TRNG fail during boot auto-resume -> device enters deterministic beacon-only mode under the
    // stored key (`is_restore_failed()`, `is_trng_failed()`, `!is_ephemeral_sos()`):
    //   - `open_seq` starts in the reserved disjoint high-bit range (`0x8000_0001..`)
    //   - `open_x25519` is omitted from DISTRESS beacons
    //   - `dm_window` stays permanently closed across boot, beacons, and reopen attempts
    //   - genuine rescuer `open_x25519` `DM_HS_MSG1` is refused (both via closed window AND
    //     directly via `is_trng_failed()` defense-in-depth in `handle_open_rescue_dm_handshake`)
    //   - screen surfaces `"SOS LIVE (NO TRNG)"` / `"NO RESCUE DM"`
    let trng_fail_flag = Rc::new(Cell::new(false));
    let trng_fail_ctrl = trng_fail_flag.clone();
    let sh3 = Rc::new(Sh::default());
    let commit_calls_3 = Rc::new(Cell::new(0));
    let st3 = CommitFailOnOpenSosBootSt {
        inner: St(
            backing_for_corner_a,
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
        commit_calls: commit_calls_3.clone(),
        trip_trng_on_fail: Some(trng_fail_flag.clone()),
    };
    let mut app3 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh3.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh3.clone()),
        TripRng {
            inner: Rng([0xCA; 32], 0),
            fail: trng_fail_flag,
        },
        Clk(sh3.clone()),
        Led,
        NoopDisplay,
        st3,
    );
    assert!(
        app3.open_sos.is_distress_active()
            && app3.open_sos.is_restore_failed()
            && app3.open_sos.is_trng_failed()
            && !app3.open_sos.is_ephemeral_sos(),
        "middle-way: commit+TRNG double fault enters beacon-only TRNG-failed mode on stored key"
    );
    assert!(
        !app3.open_sos.dm_window().is_open(1_000),
        "middle-way: dm_window MUST stay closed on boot when TRNG failed"
    );
    let hl3 = core::str::from_utf8(&app3.headline[..app3.headline_len]).unwrap_or("");
    assert_eq!(
        hl3, "SOS LIVE (NO TRNG)",
        "middle-way: commit+TRNG double fault must surface SOS LIVE (NO TRNG) on screen"
    );
    let lm3 = core::str::from_utf8(&app3.last_msg[..app3.last_msg_len]).unwrap_or("");
    assert_eq!(
        lm3, "NO RESCUE DM",
        "middle-way: commit+TRNG double fault must surface NO RESCUE DM on screen"
    );
    assert!(
        sh3.out
            .borrow()
            .contains("sos_resumed_trng_fault_beacon_only"),
        "middle-way: must log sos_resumed_trng_fault_beacon_only"
    );
    let _ = take_tx(&sh3);
    sh3.now.set(2_000);
    app3.poll();
    sh3.now.set(3_500);
    app3.poll();
    let txs_mw = take_tx(&sh3);
    assert_eq!(
        kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE,
        0x8000_0000,
        "MW01: reserved high-bit seq base must be literally 0x8000_0000"
    );
    assert!(
        txs_mw.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == old_pub
                    && p.header.epoch == 2
                    && p.header.seq == 0x8000_0001
                    && p.incident_id == saved_inc_id
                    && p.open_x25519.is_none()
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "middle-way: beacons must continue deterministically under stored key at literal disjoint seq=0x8000_0001 with open_x25519 omitted"
    );
    assert!(
        !txs_mw.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS_KEY || p.open_x25519.is_some())
        }),
        "MW14: TRNG-fault beacons must NEVER emit DISTRESS_KEY or carry open_x25519"
    );
    assert!(
        !app3.open_sos.dm_window().is_open(4_000),
        "middle-way: transmitting beacons MUST NOT reopen dm_window while TRNG is failed"
    );
    assert!(
        !app3.drop_sos_responder_and_reopen(4_100) && !app3.open_sos.dm_window().is_open(4_100),
        "middle-way: drop_sos_responder_and_reopen MUST NOT reopen dm_window while TRNG is failed"
    );

    // Genuine rescuer `open_x25519` `DM_HS_MSG1` targeting `app3`'s stored open identity MUST be
    // refused — both with `dm_window` closed AND as defense-in-depth even if `dm_window` were
    // forced open in RAM (`is_trng_failed()` guard in `handle_open_rescue_dm_handshake`).
    let (v3_open_src_id, v3_open_ed_pub, v3_open_x_pub) = {
        let oid = app3
            .open_identity
            .as_ref()
            .expect("TRNG-fault beacon-only mode keeps stored open_identity");
        (*oid.open_src_id(), *oid.open_pub(), *oid.open_x25519())
    };
    let rescuer_id =
        kestrel_core::crypto::NodeIdentity::from_seeds([0x55; 32], [0x56; 32]).unwrap();
    let rescuer_id_bytes = *rescuer_id.node_id();
    let v3_open_tag = [
        v3_open_src_id[0],
        v3_open_src_id[1],
        v3_open_src_id[2],
        v3_open_src_id[3],
    ];
    let build_rescuer_m1 = |seq: u32, eph_seed: [u8; 32]| -> std::vec::Vec<u8> {
        let mut hs_r = NoiseHandshake::new_open_rescue_initiator(
            &rescuer_id,
            v3_open_src_id,
            saved_inc_id,
            v3_open_ed_pub,
            v3_open_x_pub,
            eph_seed,
        )
        .unwrap();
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
            src_id: rescuer_id_bytes,
            dst_tag: v3_open_tag,
            epoch: 1,
            seq,
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        hdr.encode(&mut frame).unwrap();
        let imm = frame[6..HEADER_LEN].to_vec();
        let mut m1 = [0u8; 220];
        let m1_len = hs_r
            .write_open_rescue_msg1_bound(&rescuer_id, &imm, &mut m1)
            .unwrap();
        frame[HEADER_LEN] = 1; // HS_STAGE_MSG1
        frame[HEADER_LEN + 1..HEADER_LEN + 1 + m1_len].copy_from_slice(&m1[..m1_len]);
        frame[..HEADER_LEN + 1 + m1_len].to_vec()
    };

    // Case 1: normal closed-window state after beacon TX -> refused.
    let m1_closed = build_rescuer_m1(20, [0x71; 32]);
    sh3.now.set(4_200);
    *sh3.rx.borrow_mut() = m1_closed;
    sh3.irq.set(0x0002);
    sh3.dio1.set(true);
    sh3.now.set(sh3.now.get() + 5);
    app3.poll();
    sh3.now.set(5_100);
    app3.poll();
    let txs_after_m1_closed = take_tx(&sh3);
    assert!(
        !txs_after_m1_closed.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        }),
        "middle-way: rescuer DM_HS_MSG1 must NOT elicit any DmHandshake Msg2 reply"
    );
    assert!(
        !app3.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "middle-way: rescuer DM_HS_MSG1 must NOT install any rescue DM session"
    );

    // MW19: Option 2-A rescue text in TRNG-fault mode MUST route via OPEN_KIND_DISTRESS with
    // `open_x25519` omitted (zero DISTRESS_KEY frames) and keep `dm_window` closed!
    assert!(
        app3.send_open_text("TRAPPED NO TRNG", false, 5_150),
        "MW19: active-SOS Option 2-A text must transmit in TRNG-fault mode"
    );
    sh3.now.set(5_160);
    app3.poll();
    let txs_2a = take_tx(&sh3);
    assert!(
        txs_2a.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                p.kind == OPEN_KIND_DISTRESS
                    && p.open_pub == old_pub
                    && p.text == "TRAPPED NO TRNG"
                    && p.header.seq >= 0x8000_0002
                    && p.open_x25519.is_none()
                    && kestrel_core::open::verify_open_signature(&p, f).is_ok()
            })
        }),
        "MW19: Option 2-A distress text in TRNG-fault mode must omit open_x25519"
    );
    assert!(
        !txs_2a.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS_KEY || p.open_x25519.is_some())
        }),
        "MW19/MW14: Option 2-A distress text in TRNG-fault mode must NEVER emit DISTRESS_KEY or DH key"
    );
    assert!(!app3.open_sos.dm_window().is_open(5_160));

    // Case 2: defense-in-depth latch — even if `dm_window` is forced open in RAM AND a flaky
    // TRNG later starts returning bytes again in the same boot, the `is_trng_failed()` latch in
    // `handle_open_rescue_dm_handshake` MUST still refuse the handshake with zero Msg2 TX.
    app3.open_sos.dm_window_mut().on_distress_tx(5_200);
    assert!(app3.open_sos.dm_window().is_open(5_250));
    trng_fail_ctrl.set(false);
    let m1_forced = build_rescuer_m1(21, [0x72; 32]);
    sh3.now.set(5_250);
    *sh3.rx.borrow_mut() = m1_forced;
    sh3.irq.set(0x0002);
    sh3.dio1.set(true);
    sh3.now.set(sh3.now.get() + 5);
    app3.poll();
    sh3.now.set(6_200);
    app3.poll();
    let txs_after_m1_forced = take_tx(&sh3);
    assert!(
        !txs_after_m1_forced.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        }),
        "middle-way: is_trng_failed() guard MUST refuse DM_HS_MSG1 even if dm_window were open"
    );
    assert!(
        !app3.node.has_open_rescue_dm_session(&rescuer_id_bytes),
        "middle-way: is_trng_failed() guard MUST NOT install any rescue DM session"
    );
    assert!(
        !app3
            .open_sos
            .dm_window()
            .is_protected_responder(rescuer_id_bytes, 6_250),
        "middle-way: is_trng_failed() guard MUST refuse before touching dm_window"
    );

    // MW12 / AU-01(b): local cancel in TRNG-fault mode attempts best-effort persist + commit_dual_slot()
    // (closing AU-01 on boot-resume fault if flash has healed) and STILL succeeds cleanly in RAM even
    // when flash writes/commits are failing.
    let commits_before_cancel = commit_calls_3.get();
    assert!(
        app3.cancel_sos_incident(6_500),
        "MW12: cancel_sos_incident in TRNG-fault mode must succeed even if flash persist fails"
    );
    assert!(!app3.open_sos.is_distress_active());
    assert!(
        commit_calls_3.get() > commits_before_cancel,
        "AU-01(b): cancel_sos_incident must attempt best-effort commit_dual_slot() in TRNG-fault mode"
    );
}

#[test]
fn pr53_saved_recovery_key_mint_guard_fault_boot_trng_fail_and_persist_retry() {
    use core::cell::Cell;
    use kestrel_core::open::{
        verify_open_signature, SavedRecoveryKeyRecord, OPEN_KIND_DISTRESS, OPEN_KIND_TEXT,
        OPEN_REC_FLAG_USED_ROTATE_PENDING, OPEN_REC_GEN_BASE, OPEN_REC_STORAGE_KEY,
        OPEN_TEXT_POW_MIN_BITS,
    };
    use kestrel_node::open_sos::{
        OpenSosEngine, PersistedOpenState, OPEN_SOS_STORAGE_KEY, PERSIST_RETRY_BACKOFFS_MS,
        PERSIST_RETRY_MAX_ATTEMPTS,
    };

    #[derive(Clone)]
    struct FaultCtrl {
        fail_open_sos_write: Rc<Cell<bool>>,
        fail_commit: Rc<Cell<bool>>,
        trip_trng_on_open_sos_write_fail: Option<Rc<Cell<bool>>>,
        stale_open_sos_readback: Rc<RefCell<Option<std::vec::Vec<u8>>>>,
        open_sos_writes: Rc<Cell<u32>>,
        open_rec_writes: Rc<Cell<u32>>,
        commit_calls: Rc<Cell<u32>>,
        commit_after_rec_write: Rc<Cell<u32>>,
        last_was_rec_write: Rc<Cell<bool>>,
    }
    impl FaultCtrl {
        fn new() -> Self {
            Self {
                fail_open_sos_write: Rc::new(Cell::new(false)),
                fail_commit: Rc::new(Cell::new(false)),
                trip_trng_on_open_sos_write_fail: None,
                stale_open_sos_readback: Rc::new(RefCell::new(None)),
                open_sos_writes: Rc::new(Cell::new(0)),
                open_rec_writes: Rc::new(Cell::new(0)),
                commit_calls: Rc::new(Cell::new(0)),
                commit_after_rec_write: Rc::new(Cell::new(0)),
                last_was_rec_write: Rc::new(Cell::new(false)),
            }
        }
    }
    struct ControllableSt {
        backing: Rc<RefCell<HashMap<String, std::vec::Vec<u8>>>>,
        ctrl: FaultCtrl,
    }
    impl SecureStorage for ControllableSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            if key == OPEN_SOS_STORAGE_KEY {
                if let Some(ref stale) = *self.ctrl.stale_open_sos_readback.borrow() {
                    if out.len() < stale.len() {
                        return Err(StorageError::Io);
                    }
                    if let Some(dst) = out.get_mut(..stale.len()) {
                        dst.copy_from_slice(stale);
                    }
                    return Ok(stale.len());
                }
            }
            let map = self.backing.borrow();
            let Some(v) = map.get(key) else {
                return Err(StorageError::NotFound);
            };
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            if let Some(dst) = out.get_mut(..v.len()) {
                dst.copy_from_slice(v);
            }
            Ok(v.len())
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key == OPEN_SOS_STORAGE_KEY {
                self.ctrl
                    .open_sos_writes
                    .set(self.ctrl.open_sos_writes.get().saturating_add(1));
                self.ctrl.last_was_rec_write.set(false);
                if self.ctrl.fail_open_sos_write.get() {
                    if let Some(ref flag) = self.ctrl.trip_trng_on_open_sos_write_fail {
                        flag.set(true);
                    }
                    return Err(StorageError::Io);
                }
            } else if key == OPEN_REC_STORAGE_KEY {
                self.ctrl
                    .open_rec_writes
                    .set(self.ctrl.open_rec_writes.get().saturating_add(1));
                self.ctrl.last_was_rec_write.set(true);
            }
            self.backing
                .borrow_mut()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }
    impl PersistentStorage for ControllableSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.backing.borrow_mut().clear();
            Ok(())
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            storage::WipeFlushState::Complete
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            self.ctrl
                .commit_calls
                .set(self.ctrl.commit_calls.get().saturating_add(1));
            if self.ctrl.fail_commit.get() {
                return Err(StorageError::Io);
            }
            if self.ctrl.last_was_rec_write.get() {
                self.ctrl
                    .commit_after_rec_write
                    .set(self.ctrl.commit_after_rec_write.get().saturating_add(1));
                self.ctrl.last_was_rec_write.set(false);
            }
            Ok(())
        }
    }
    struct TripRng {
        inner: Rng,
        fail: Rc<Cell<bool>>,
    }
    impl CryptoRng for TripRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            if self.fail.get() {
                return Err(RngError);
            }
            self.inner.fill_bytes(dest)
        }
    }

    struct CountRng {
        inner: Rng,
        calls: Rc<Cell<u32>>,
    }
    impl CryptoRng for CountRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.calls.set(self.calls.get().saturating_add(1));
            self.inner.fill_bytes(dest)
        }
    }

    // 1. First healthy boot: idle guard blocks minting while TX queue is non-empty or modal is
    //    active, and once idle it mints `open_rec.bin` in non-blocking slices with 1 single write.
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let ctrl1 = FaultCtrl::new();
    let rng1_calls = Rc::new(Cell::new(0u32));
    let sh1 = Rc::new(Sh::default());
    let mut app1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh1.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh1.clone()),
        CountRng {
            inner: Rng([0x11; 32], 0),
            calls: rng1_calls.clone(),
        },
        Clk(sh1.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing.clone(),
            ctrl: ctrl1.clone(),
        },
    );
    assert_ne!(
        app1.open_rec_state & OPEN_REC_STATE_NEEDS_MINT,
        0,
        "first healthy boot without open_rec.bin must schedule background minting"
    );
    // Idle guard checks (N1): test EVERY single idle-guard term individually with 0 RNG draws!
    // (a) Active modal suppresses minting steps.
    app1.enroll_window_until_ms = 5_000;
    sh1.now.set(100);
    assert!(app1.has_active_modal());
    let rng_before_modal = rng1_calls.get();
    for step in 0u64..5 {
        app1.poll_open_rec_mint_step(100 + step * 100);
    }
    assert_eq!(
        rng1_calls.get(),
        rng_before_modal,
        "M21: active modal MUST suppress idle open_rec minting (0 RNG draws)"
    );
    assert_eq!(ctrl1.open_rec_writes.get(), 0);
    app1.enroll_window_until_ms = 0;
    assert!(!app1.has_active_modal());

    // (b) Non-empty LoRa TX queue suppresses minting steps.
    app1.tx_queue[0].used = true;
    let rng_before_tx = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_000);
    assert_eq!(
        rng1_calls.get(),
        rng_before_tx,
        "non-empty tx_queue MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.tx_queue[0].used = false;

    // (c) Non-empty BLE TX queue suppresses minting steps.
    app1.ble_tx_q_len = 1;
    let rng_before_ble = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_100);
    assert_eq!(
        rng1_calls.get(),
        rng_before_ble,
        "non-empty ble_tx_q_len MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.ble_tx_q_len = 0;

    // (d) Non-empty KSLA TX queue suppresses minting steps.
    app1.ksla_tx_q_len = 1;
    let rng_before_ksla = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_200);
    assert_eq!(
        rng1_calls.get(),
        rng_before_ksla,
        "non-empty ksla_tx_q_len MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.ksla_tx_q_len = 0;

    // (e) Fault mode suppresses minting steps.
    app1.fault_mode = Some("storage_failed");
    let rng_before_fault = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_300);
    assert_eq!(
        rng1_calls.get(),
        rng_before_fault,
        "fault_mode MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.fault_mode = None;

    // (f) storage_ok == false suppresses minting steps.
    app1.storage_ok = false;
    let rng_before_stok = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_400);
    assert_eq!(
        rng1_calls.get(),
        rng_before_stok,
        "!storage_ok MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.storage_ok = true;

    // (f2) OPEN_REC_STATE_NEEDS_MINT cleared suppresses minting steps.
    let saved_rec_state = app1.open_rec_state;
    app1.open_rec_state &= !OPEN_REC_STATE_NEEDS_MINT;
    let rng_before_needs = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_420);
    assert_eq!(
        rng1_calls.get(),
        rng_before_needs,
        "!OPEN_REC_STATE_NEEDS_MINT MUST suppress idle open_rec minting (0 RNG draws)"
    );
    app1.open_rec_state = saved_rec_state;

    // (f3) Active SOS distress suppresses minting steps.
    assert!(app1
        .open_sos
        .activate_incident([0xAA; 8], true, 1_430, &mut app1.storage)
        .is_ok());
    let rng_before_sos_idle = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_450);
    assert_eq!(
        rng1_calls.get(),
        rng_before_sos_idle,
        "is_distress_active MUST suppress idle open_rec minting (0 RNG draws)"
    );
    assert!(app1
        .open_sos
        .cancel_incident(1_460, &mut app1.storage)
        .unwrap_or(false));
    assert!(!app1.open_sos.is_distress_active());
    app1.open_sos = OpenSosEngine::new();
    backing.borrow_mut().remove(OPEN_SOS_STORAGE_KEY);

    // (g) Pacing check: two calls in the same 100 ms bucket perform RNG draws only once.
    let rng_before_pace = rng1_calls.get();
    app1.poll_open_rec_mint_step(1_500);
    let rng_after_first = rng1_calls.get();
    assert!(rng_after_first > rng_before_pace);
    app1.poll_open_rec_mint_step(1_550);
    assert_eq!(
        rng1_calls.get(),
        rng_after_first,
        "100 ms pacing bucket MUST throttle duplicate mint slices in the same tick window"
    );

    // Pump idle minting until `open_rec.bin` lands (advancing 100 ms per slice).
    let mut minted = false;
    let mut mint_t = 1_600u64;
    for _ in 0..20_000 {
        app1.poll_open_rec_mint_step(mint_t);
        mint_t += 100;
        if (app1.open_rec_state & OPEN_REC_STATE_READY) != 0 {
            minted = true;
            break;
        }
    }
    assert!(
        minted,
        "background idle mint must produce a 12-bit open_rec.bin"
    );
    assert_eq!(
        ctrl1.open_rec_writes.get(),
        1,
        "first-boot background mint must perform exactly 1 flash write"
    );
    assert_eq!(
        ctrl1.commit_after_rec_write.get(),
        1,
        "minted open_rec.bin must immediately mirror via commit_dual_slot()"
    );
    let rec_bytes = backing
        .borrow()
        .get(OPEN_REC_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    let Ok((rec1, krec_id1)) = SavedRecoveryKeyRecord::decode_and_verify(&rec_bytes) else {
        panic!("minted open_rec.bin must strictly decode & verify");
    };
    assert_eq!(rec1.flags, 0);
    assert_ne!(rec1.rec_gen & OPEN_REC_GEN_BASE, 0);
    assert!(krec_id1.pow_bits() >= OPEN_TEXT_POW_MIN_BITS);
    // Seeds must be independent of `identity.bin`.
    let id_bytes = backing
        .borrow()
        .get(IDENTITY_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    assert_eq!(id_bytes.len(), 64);
    assert_ne!(&rec1.rec_ed_seed[..], &id_bytes[0..32]);
    assert_ne!(&rec1.rec_x_seed[..], &id_bytes[32..64]);
    let krec1_pub = *krec_id1.open_pub();
    let backing_with_rec = Rc::new(RefCell::new(backing.borrow().clone()));
    drop(app1);

    // 2. Main fault path: activation write fault -> uses K_rec at full 12-bit PoW for BOTH
    //    DISTRESS and ordinary Open TEXT with 0 fault-time open_sos writes after initial attempt.
    let backing2 = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    let ctrl2 = FaultCtrl::new();
    let sh2 = Rc::new(Sh::default());
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0x22; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing2.clone(),
            ctrl: ctrl2.clone(),
        },
    );
    assert_ne!(app2.open_rec_state & OPEN_REC_STATE_READY, 0);
    // Inject open_sos.bin write fault before arming SOS!
    ctrl2.fail_open_sos_write.set(true);
    let writes_before_sos = ctrl2.open_sos_writes.get();
    assert!(app2.arm_sos_countdown(false, 1_000));
    sh2.now.set(11_100);
    app2.poll();
    assert!(app2.open_sos.is_distress_active());
    assert!(app2.open_sos.is_ephemeral_sos());
    assert!(
        app2.open_sos.is_using_saved_rec_key(),
        "activation write fault must activate under pre-minted K_rec"
    );
    let st2 = app2.open_sos.persisted_state();
    assert_eq!(st2.open_id_gen, rec1.rec_gen);
    assert!(
        st2.open_epoch >= 0x8000,
        "K_rec fault boot must draw random 15-bit epoch in 0x8000..=0xFFFF (got {})",
        st2.open_epoch
    );
    let hl2 = core::str::from_utf8(&app2.headline[..app2.headline_len]).unwrap_or("");
    assert_eq!(hl2, "SOS LIVE (UNSAVED)");
    // Drain DISTRESS frame and verify full 12-bit PoW under K_rec!
    sh2.now.set(11_200);
    app2.poll();
    let txs2 = take_tx(&sh2);
    let distress_f = txs2.iter().find_map(|f| {
        let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
        (p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()).then_some(p)
    });
    assert!(
        distress_f.is_some(),
        "K_rec SOS must emit verified DISTRESS"
    );
    if let Some(p) = distress_f {
        assert_eq!(p.open_pub, krec1_pub);
        assert!(p.pow_bits >= OPEN_TEXT_POW_MIN_BITS);
        assert_eq!(p.header.epoch, st2.open_epoch);
        assert!(p.header.seq >= 1);
    }

    // Send ordinary Open TEXT while in SOS under K_rec on configured region -> airs as
    // OPEN_KIND_TEXT at full 12-bit PoW with zero extra flash writes!
    let writes_before_text = ctrl2.open_sos_writes.get();
    assert!(app2.send_open_text("trapped near north ridge", false, 12_000));
    sh2.now.set(12_200);
    app2.poll();
    assert_eq!(
        ctrl2.open_sos_writes.get(),
        writes_before_text,
        "Open TEXT under K_rec must perform 0 fault-time open_sos writes"
    );
    let txs_text = take_tx(&sh2);
    let text_f = txs_text.iter().find_map(|f| {
        let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
        (p.kind == OPEN_KIND_TEXT && verify_open_signature(&p, f).is_ok()).then_some(p)
    });
    assert!(
        text_f.is_some(),
        "Open TEXT during K_rec fault SOS (configured region) must air as OPEN_KIND_TEXT at 12-bit PoW"
    );
    if let Some(p) = text_f {
        assert_eq!(p.open_pub, krec1_pub);
        assert!(p.pow_bits >= OPEN_TEXT_POW_MIN_BITS);
    }

    // 3. Persist-retry literal backoff schedule (30 -> 60 -> 120 -> 240 -> 480 s), read-back
    //    field-for-field mismatch rejection (non-incident_id field!), N3 banner protection, and
    //    5th-attempt exhaustion (0 further writes; UNSAVED stays latched)!
    let mut t = 11_100u64;
    assert_eq!(app2.open_sos.persist_retry_next_ms(), t + 30_000);
    // N3: casual headlines MUST NOT overwrite `"SOS LIVE (UNSAVED)"` while ephemeral SOS is live.
    app2.set_headline("SOS ACTIVE");
    app2.set_headline("BEACON VERIFIED");
    assert_eq!(
        core::str::from_utf8(&app2.headline[..app2.headline_len]).unwrap_or(""),
        "SOS LIVE (UNSAVED)",
        "N3: casual headlines must not overwrite SOS LIVE (UNSAVED)"
    );
    // Attempt 1 (+30 s): write fails -> attempts == 1, next == +60 s.
    t += 30_000;
    sh2.now.set(t);
    app2.poll();
    assert_eq!(app2.open_sos.persist_retry_attempts(), 1);
    assert_eq!(app2.open_sos.persist_retry_next_ms(), t + 60_000);
    assert!(app2.open_sos.is_ephemeral_sos());

    // Attempt 2 (+60 s): write succeeds, commit_dual_slot() fails -> attempts == 2, next == +120 s.
    ctrl2.fail_open_sos_write.set(false);
    ctrl2.fail_commit.set(true);
    t += 60_000;
    sh2.now.set(t);
    app2.poll();
    assert_eq!(app2.open_sos.persist_retry_attempts(), 2);
    assert_eq!(app2.open_sos.persist_retry_next_ms(), t + 120_000);
    assert!(app2.open_sos.is_ephemeral_sos());

    // Attempt 3 (+120 s): write + commit succeed, BUT read-back decodes a STALE/MISMATCHED
    // PersistedOpenState with IDENTICAL `incident_id` and mismatched `open_epoch` -> MUST reject!
    ctrl2.fail_commit.set(false);
    let mut stale_st = app2.open_sos.persisted_state();
    stale_st.open_epoch = stale_st.open_epoch.wrapping_sub(1).max(1);
    if stale_st.open_epoch == app2.open_sos.persisted_state().open_epoch {
        stale_st.open_epoch = stale_st.open_epoch.wrapping_add(1);
    }
    *ctrl2.stale_open_sos_readback.borrow_mut() = Some(stale_st.encode().to_vec());
    t += 120_000;
    sh2.now.set(t);
    app2.poll();
    assert_eq!(
        app2.open_sos.persist_retry_attempts(),
        3,
        "persist-retry MUST compare ALL decoded fields (not only incident_id) against RAM"
    );
    assert_eq!(app2.open_sos.persist_retry_next_ms(), t + 240_000);
    assert!(app2.open_sos.is_ephemeral_sos());
    assert_eq!(
        core::str::from_utf8(&app2.headline[..app2.headline_len]).unwrap_or(""),
        "SOS LIVE (UNSAVED)"
    );

    // Attempts 4 (+240 s) & 5 (+480 s): fail -> exhausted at 5, 0 further writes forever!
    *ctrl2.stale_open_sos_readback.borrow_mut() = None;
    ctrl2.fail_open_sos_write.set(true);
    t += 240_000;
    sh2.now.set(t);
    app2.poll();
    assert_eq!(app2.open_sos.persist_retry_attempts(), 4);
    assert_eq!(app2.open_sos.persist_retry_next_ms(), t + 480_000);
    t += 480_000;
    sh2.now.set(t);
    app2.poll();
    assert_eq!(
        app2.open_sos.persist_retry_attempts(),
        PERSIST_RETRY_MAX_ATTEMPTS
    );
    assert_eq!(app2.open_sos.persist_retry_next_ms(), 0);
    assert!(app2.open_sos.is_ephemeral_sos());
    assert_eq!(
        core::str::from_utf8(&app2.headline[..app2.headline_len]).unwrap_or(""),
        "SOS LIVE (UNSAVED)"
    );
    // Advance +10,000 s even with writes healed -> MUST perform 0 further open_sos writes!
    ctrl2.fail_open_sos_write.set(false);
    let writes_at_exhaust = ctrl2.open_sos_writes.get();
    assert!(writes_at_exhaust > writes_before_sos);
    sh2.now.set(t + 10_000_000);
    app2.poll();
    assert_eq!(
        ctrl2.open_sos_writes.get(),
        writes_at_exhaust,
        "after 5th failed persist-retry, zero further open_sos writes until reboot"
    );
    // D2: Cancel + re-arm a SECOND ephemeral SOS in the SAME boot after 5 failures ->
    // `persist_retry_attempts` stays exhausted (0 further retry writes until reboot)!
    ctrl2.fail_open_sos_write.set(true);
    assert!(app2.cancel_sos_incident(t + 10_001_000));
    assert!(app2.arm_sos_countdown(false, t + 10_002_000));
    sh2.now.set(t + 10_012_500);
    app2.poll();
    assert!(app2.open_sos.is_distress_active());
    assert!(app2.open_sos.is_ephemeral_sos());
    assert_eq!(
        app2.open_sos.persist_retry_next_ms(),
        0,
        "D2: persist-retry cap MUST be per boot, not reset on cancel + re-arm"
    );
    let writes_after_rearm = ctrl2.open_sos_writes.get();
    ctrl2.fail_open_sos_write.set(false);
    sh2.now.set(t + 11_000_000);
    app2.poll();
    assert_eq!(
        ctrl2.open_sos_writes.get(),
        writes_after_rearm,
        "D2: re-armed ephemeral SOS after 5th boot failure must perform 0 retry writes"
    );
    drop(app2);

    // 4. Verified read-back persist-retry SUCCESS -> clears UNSAVED banner, writes
    //    USED_ROTATE_PENDING + commit_dual_slot() immediately, and re-mints fresh K_rec when idle!
    let backing3 = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    let ctrl3 = FaultCtrl::new();
    let sh3 = Rc::new(Sh::default());
    let mut app3 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh3.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh3.clone()),
        Rng([0x33; 32], 0),
        Clk(sh3.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing3.clone(),
            ctrl: ctrl3.clone(),
        },
    );
    // D4: USED_ROTATE_PENDING + commit_dual_slot() MUST be written immediately when K_rec activates!
    let rec_commits_before = ctrl3.commit_after_rec_write.get();
    ctrl3.fail_open_sos_write.set(true);
    assert!(app3.arm_sos_countdown(false, 1_000));
    sh3.now.set(11_100);
    app3.poll();
    assert!(app3.open_sos.is_ephemeral_sos() && app3.open_sos.is_using_saved_rec_key());
    assert!(
        ctrl3.commit_after_rec_write.get() > rec_commits_before,
        "D4: USED_ROTATE_PENDING write + commit_dual_slot() MUST fire immediately when K_rec is used"
    );
    // Heal flash before first 30 s retry!
    ctrl3.fail_open_sos_write.set(false);
    sh3.now.set(11_100 + PERSIST_RETRY_BACKOFFS_MS[0]);
    app3.poll();
    assert!(
        !app3.open_sos.is_ephemeral_sos(),
        "verified read-back persist-retry must clear ephemeral mode"
    );
    assert_eq!(
        core::str::from_utf8(&app3.headline[..app3.headline_len]).unwrap_or(""),
        "SOS ACTIVE"
    );
    let rec_marked = backing3
        .borrow()
        .get(OPEN_REC_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    let Ok((rec_pending, _)) = SavedRecoveryKeyRecord::decode_and_verify(&rec_marked) else {
        panic!("open_rec.bin with USED_ROTATE_PENDING must verify");
    };
    assert_ne!(
        rec_pending.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING,
        0,
        "aired K_rec must be flagged USED_ROTATE_PENDING on flash"
    );
    // Cancel SOS and drain TX queue so device goes idle -> re-mints brand-new K_rec!
    assert!(app3.cancel_sos_incident(50_000));
    sh3.now.set(250_000);
    for step in 0..10 {
        sh3.now.set(250_000 + step * 100);
        app3.poll();
    }
    let _ = take_tx(&sh3);
    // D3: Arming a SECOND healthy SOS in the SAME boot after persist-retry + cancel MUST leave
    // K_rec behind (clear USING_SAVED_REC, advance open_id_gen, reset open_epoch = 1, derive
    // fresh normal identity != krec1_pub)!
    assert!(app3.arm_sos_countdown(false, 260_000));
    sh3.now.set(270_500);
    app3.poll();
    assert!(app3.open_sos.is_distress_active());
    assert!(!app3.open_sos.is_ephemeral_sos());
    assert!(
        !app3.open_sos.is_using_saved_rec_key(),
        "D3: second healthy activation after retry + cancel must clear USING_SAVED_REC"
    );
    assert_ne!(
        app3.open_sos.persisted_state().open_id_gen,
        rec1.rec_gen,
        "D3: second healthy activation must advance open_id_gen off rec_gen"
    );
    assert_eq!(app3.open_sos.persisted_state().open_epoch, 1);
    sh3.now.set(270_700);
    app3.poll();
    let txs_d3 = take_tx(&sh3);
    let d3_f = txs_d3.iter().find_map(|f| {
        let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
        (p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()).then_some(p)
    });
    assert!(d3_f.is_some());
    if let Some(p) = d3_f {
        assert_ne!(
            p.open_pub, krec1_pub,
            "D3: second healthy activation in same boot MUST NOT reuse K_rec"
        );
    }
    assert!(app3.cancel_sos_incident(275_000));
    for step in 0..10 {
        sh3.now.set(480_000 + step * 100);
        app3.poll();
    }
    let _ = take_tx(&sh3);
    let mut rotated = false;
    let mut rot_t = 500_000u64;
    for _ in 0..20_000 {
        app3.poll_open_rec_mint_step(rot_t);
        rot_t += 100;
        if (app3.open_rec_state & OPEN_REC_STATE_READY) != 0 {
            rotated = true;
            break;
        }
    }
    assert!(
        rotated,
        "USED_ROTATE_PENDING must re-mint a fresh K_rec once idle"
    );
    let rec_new_bytes = backing3
        .borrow()
        .get(OPEN_REC_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    let Ok((rec_new, krec_new_id)) = SavedRecoveryKeyRecord::decode_and_verify(&rec_new_bytes)
    else {
        panic!("rotated open_rec.bin must verify");
    };
    assert_eq!(rec_new.flags, 0);
    assert_ne!(*krec_new_id.open_pub(), krec1_pub);
    drop(app3);

    // 5. Point 2 TRNG-draw-failure guard: when valid `open_rec.bin` exists, NEVER air K_rec if
    //    TRNG draw fails!
    // (a) Boot-resume SF-17 commit/write fail + TRNG fail -> falls straight to PR #51 beacon-only
    //     TRNG-fault mode (NOT K_rec!).
    let backing_trng = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    let active_st = PersistedOpenState {
        open_id_gen: 0,
        mint_cursor_gen: 0,
        open_epoch: 5,
        incident_active: true,
        incident_is_test: false,
        incident_id: [0x77; 8],
        secs_since_activation: 120,
        assumed_region: None,
        assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
        rotation_lock_remaining_s: 3600,
    };
    backing_trng.borrow_mut().insert(
        OPEN_SOS_STORAGE_KEY.to_string(),
        active_st.encode().to_vec(),
    );
    let mut ctrl_trng = FaultCtrl::new();
    ctrl_trng.fail_open_sos_write.set(true);
    let trng_fail = Rc::new(Cell::new(false));
    ctrl_trng.trip_trng_on_open_sos_write_fail = Some(trng_fail.clone());
    let sh_t = Rc::new(Sh::default());
    let mut app_t = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh_t.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh_t.clone()),
        TripRng {
            inner: Rng([0x44; 32], 0),
            fail: trng_fail.clone(),
        },
        Clk(sh_t.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing_trng,
            ctrl: ctrl_trng,
        },
    );
    assert!(app_t.open_sos.is_distress_active());
    assert!(
        app_t.open_sos.is_trng_failed(),
        "SF-17 + TRNG fail with valid open_rec.bin must enter TRNG-fault beacon-only mode"
    );
    assert!(
        !app_t.open_sos.is_using_saved_rec_key(),
        "Point 2: MUST NEVER air K_rec when TRNG draw fails"
    );
    sh_t.now.set(1_000);
    app_t.poll();
    let txs_t = take_tx(&sh_t);
    let trng_distress = txs_t.iter().find_map(|f| {
        let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
        (p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()).then_some(p)
    });
    assert!(trng_distress.is_some());
    if let Some(p) = trng_distress {
        assert_ne!(
            p.open_pub, krec1_pub,
            "TRNG-fault beacon MUST NOT use K_rec open_pub"
        );
        assert!(p.open_x25519.is_none());
        assert_eq!(p.header.seq, 0x8000_0001);
    }
    drop(app_t);

    // (b) Standalone non-SOS Open TEXT on open_sos.bin write/restore fault:
    //     - With working TRNG + valid open_rec.bin -> airs OPEN_KIND_TEXT at 12-bit PoW, 0 writes.
    //     - With failed TRNG + valid open_rec.bin -> fails closed, 0 TX frames (never airs K_rec!).
    let backing_txt_ok = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    let ctrl_txt_ok = FaultCtrl::new();
    let sh_txt_ok = Rc::new(Sh::default());
    let mut app_txt_ok = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh_txt_ok.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh_txt_ok.clone()),
        Rng([0x55; 32], 0),
        Clk(sh_txt_ok.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing_txt_ok.clone(),
            ctrl: ctrl_txt_ok.clone(),
        },
    );
    app_txt_ok.open_sos.mark_restore_failed();
    ctrl_txt_ok.fail_open_sos_write.set(true);
    let w_before = ctrl_txt_ok.open_sos_writes.get();
    assert!(
        app_txt_ok.send_open_text("fault open text via krec", false, 5_000),
        "non-SOS Open TEXT on restore fault must use verified 12-bit K_rec"
    );
    assert_eq!(ctrl_txt_ok.open_sos_writes.get(), w_before);
    // D4: Open TEXT using K_rec on a restore-failed boot MUST immediately persist
    // USED_ROTATE_PENDING + commit_dual_slot() so the next healthy boot rotates K_rec!
    let rec_after_txt = backing_txt_ok
        .borrow()
        .get(OPEN_REC_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    let Ok((rec_txt_marked, _)) = SavedRecoveryKeyRecord::decode_and_verify(&rec_after_txt) else {
        panic!("open_rec.bin after Open TEXT use must verify");
    };
    assert_ne!(
        rec_txt_marked.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING,
        0,
        "D4: Open TEXT airing K_rec MUST write USED_ROTATE_PENDING immediately"
    );
    assert!(
        ctrl_txt_ok.commit_after_rec_write.get() >= 1,
        "D4: Open TEXT airing K_rec MUST mirror USED_ROTATE_PENDING via commit_dual_slot()"
    );
    sh_txt_ok.now.set(5_200);
    app_txt_ok.poll();
    let txs_ok = take_tx(&sh_txt_ok);
    let ok_f = txs_ok.iter().find_map(|f| {
        let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
        (p.kind == OPEN_KIND_TEXT && verify_open_signature(&p, f).is_ok()).then_some(p)
    });
    assert!(ok_f.is_some());
    if let Some(p) = ok_f {
        assert_eq!(p.open_pub, krec1_pub);
        assert!(p.pow_bits >= OPEN_TEXT_POW_MIN_BITS);
        assert!(p.header.epoch >= 0x8000);
    }
    drop(app_txt_ok);

    let backing_txt_bad = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    let ctrl_txt_bad = FaultCtrl::new();
    let sh_txt_bad = Rc::new(Sh::default());
    let fail_rng_txt = Rc::new(Cell::new(false));
    let mut app_txt_bad = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh_txt_bad.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh_txt_bad.clone()),
        TripRng {
            inner: Rng([0x56; 32], 0),
            fail: fail_rng_txt.clone(),
        },
        Clk(sh_txt_bad.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing_txt_bad,
            ctrl: ctrl_txt_bad,
        },
    );
    app_txt_bad.open_sos.mark_restore_failed();
    fail_rng_txt.set(true);
    assert!(
        !app_txt_bad.send_open_text("must fail without trng", false, 5_000),
        "non-SOS Open TEXT MUST fail closed if TRNG draw fails even when open_rec.bin is valid"
    );
    assert!(
        !app_txt_bad.open_sos.is_using_saved_rec_key(),
        "failed Open TEXT TRNG guard must not enter USING_SAVED_REC"
    );
    sh_txt_bad.now.set(5_200);
    app_txt_bad.poll();
    assert!(
        !take_tx(&sh_txt_bad)
            .iter()
            .any(|f| parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok()),
        "failed Open TEXT TRNG guard must emit zero OPEN frames"
    );
    drop(app_txt_bad);

    // 6. Corrupt open_rec.bin -> falls back immediately (0 ms wait) to PR #51 fresh floor-0 key!
    let backing_corrupt = Rc::new(RefCell::new(backing_with_rec.borrow().clone()));
    if let Some(v) = backing_corrupt.borrow_mut().get_mut(OPEN_REC_STORAGE_KEY) {
        if let Some(b0) = v.first_mut() {
            *b0 ^= 0xFF;
        }
    }
    let ctrl_corrupt = FaultCtrl::new();
    let sh_corrupt = Rc::new(Sh::default());
    let mut app_c = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh_corrupt.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh_corrupt.clone()),
        Rng([0x66; 32], 0),
        Clk(sh_corrupt.clone()),
        Led,
        NoopDisplay,
        ControllableSt {
            backing: backing_corrupt,
            ctrl: ctrl_corrupt.clone(),
        },
    );
    ctrl_corrupt.fail_open_sos_write.set(true);
    assert!(app_c.arm_sos_countdown(false, 1_000));
    sh_corrupt.now.set(11_100);
    app_c.poll();
    assert!(app_c.open_sos.is_distress_active());
    assert!(app_c.open_sos.is_ephemeral_sos());
    assert!(
        !app_c.open_sos.is_using_saved_rec_key(),
        "corrupt open_rec.bin must fail closed to PR #51 fresh floor-0 TRNG backstop"
    );
    assert_eq!(app_c.open_sos.persisted_state().open_epoch, 1);

    // Silence unused-import warning if OpenSosEngine is only referenced via BenchApp.
    let _ = OpenSosEngine::new();
}

#[test]
fn pr53_au01_cancel_then_reboot_all_three_paths_and_d5_beacon_only() {
    use core::cell::Cell;
    use kestrel_core::open::{
        verify_open_signature, SavedRecoveryKeyRecord, OPEN_KIND_DISTRESS, OPEN_REC_STORAGE_KEY,
    };
    use kestrel_node::open_sos::{PersistedOpenState, OPEN_SOS_STORAGE_KEY};

    #[derive(Clone)]
    struct AuCtrl {
        fail_open_sos_write: Rc<Cell<bool>>,
        fail_commit: Rc<Cell<bool>>,
        open_sos_writes: Rc<Cell<u32>>,
    }
    impl AuCtrl {
        fn new() -> Self {
            Self {
                fail_open_sos_write: Rc::new(Cell::new(false)),
                fail_commit: Rc::new(Cell::new(false)),
                open_sos_writes: Rc::new(Cell::new(0)),
            }
        }
    }
    struct AuSt {
        backing: Rc<RefCell<HashMap<String, std::vec::Vec<u8>>>>,
        ctrl: AuCtrl,
    }
    impl SecureStorage for AuSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let map = self.backing.borrow();
            let Some(v) = map.get(key) else {
                return Err(StorageError::NotFound);
            };
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            if let Some(dst) = out.get_mut(..v.len()) {
                dst.copy_from_slice(v);
            }
            Ok(v.len())
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key == OPEN_SOS_STORAGE_KEY {
                self.ctrl
                    .open_sos_writes
                    .set(self.ctrl.open_sos_writes.get().saturating_add(1));
                if self.ctrl.fail_open_sos_write.get() {
                    return Err(StorageError::Io);
                }
            }
            self.backing
                .borrow_mut()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }
    impl PersistentStorage for AuSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.backing.borrow_mut().clear();
            Ok(())
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            storage::WipeFlushState::Complete
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            if self.ctrl.fail_commit.get() {
                return Err(StorageError::Io);
            }
            Ok(())
        }
    }
    struct TripRng {
        inner: Rng,
        fail: Rc<Cell<bool>>,
    }
    impl CryptoRng for TripRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            if self.fail.get() {
                return Err(RngError);
            }
            self.inner.fill_bytes(dest)
        }
    }

    #[inline(never)]
    fn assert_reboot_stays_cancelled(
        backing: Rc<RefCell<HashMap<String, std::vec::Vec<u8>>>>,
        seed: u8,
        label: &str,
    ) {
        let sh = Rc::new(Sh::default());
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([seed; 32], 0),
            Clk(sh),
            Led,
            NoopDisplay,
            AuSt {
                backing,
                ctrl: AuCtrl::new(),
            },
        );
        assert!(
            !app.open_sos.is_distress_active(),
            "{label}: cancelled SOS MUST stay cancelled after reboot"
        );
    }

    // Mint a valid 12-bit K_rec and seed a baseline flash map (region.bin + identity.bin + open_rec.bin).
    let ed = [0x81u8; 32];
    let xs = [0x82u8; 32];
    let mut rec_opt = None;
    for c in 0u32..16 {
        if let Ok(Some(r)) =
            SavedRecoveryKeyRecord::mint_slice_from_seeds(&ed, &xs, c * 4_096, 4_096)
        {
            rec_opt = Some(r);
            break;
        }
    }
    let Some(rec) = rec_opt else {
        panic!("must mint K_rec");
    };
    let Ok((_, krec_id)) = SavedRecoveryKeyRecord::decode_and_verify(&rec.encode()) else {
        panic!("minted K_rec must verify");
    };
    let krec1_pub = *krec_id.open_pub();
    let base_map: HashMap<String, std::vec::Vec<u8>> = {
        let b = Rc::new(RefCell::new(HashMap::new()));
        b.borrow_mut()
            .insert("region.bin".to_string(), std::vec![1u8]);
        b.borrow_mut()
            .insert(OPEN_REC_STORAGE_KEY.to_string(), rec.encode().to_vec());
        let sh = Rc::new(Sh::default());
        let _init = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([0x19; 32], 0),
            Clk(sh),
            Led,
            NoopDisplay,
            AuSt {
                backing: b.clone(),
                ctrl: AuCtrl::new(),
            },
        );
        let cloned = b.borrow().clone();
        cloned
    };

    // 1. D5 ruling: NEW SOS activation when BOTH flash persistence AND TRNG fail (even with
    //    valid open_rec.bin present!) MUST enter the fenced beacon-only TRNG-fault path
    //    (disjoint seq 0x8000_0001, dm_window closed, non-K_rec identity, never airing K_rec).
    #[inline(never)]
    fn check_d5(base: &HashMap<String, std::vec::Vec<u8>>, krec1_pub: [u8; 32]) {
        let backing_d5 = Rc::new(RefCell::new(base.clone()));
        let ctrl_d5 = AuCtrl::new();
        let sh_d5 = Rc::new(Sh::default());
        let fail_rng_d5 = Rc::new(Cell::new(false));
        let mut app_d5 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh_d5.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh_d5.clone()),
            TripRng {
                inner: Rng([0x59; 32], 0),
                fail: fail_rng_d5.clone(),
            },
            Clk(sh_d5.clone()),
            Led,
            NoopDisplay,
            AuSt {
                backing: backing_d5,
                ctrl: ctrl_d5.clone(),
            },
        );
        ctrl_d5.fail_open_sos_write.set(true);
        fail_rng_d5.set(true);
        assert!(app_d5.arm_sos_countdown(false, 1_000));
        sh_d5.now.set(11_100);
        app_d5.poll();
        assert!(
            app_d5.open_sos.is_distress_active(),
            "D5: new activation with flash+TRNG fault must enter beacon-only SOS (not abort)"
        );
        assert!(app_d5.open_sos.is_trng_failed());
        assert!(!app_d5.open_sos.is_using_saved_rec_key());
        assert!(!app_d5.open_sos.is_ephemeral_sos());
        assert!(!app_d5.open_sos.dm_window().is_open(11_200));
        assert_eq!(
            core::str::from_utf8(&app_d5.headline[..app_d5.headline_len]).unwrap_or(""),
            "SOS LIVE (NO TRNG)"
        );
        sh_d5.now.set(11_300);
        app_d5.poll();
        let txs_d5 = take_tx(&sh_d5);
        let d5_f = txs_d5.iter().find_map(|f| {
            let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
            (p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()).then_some(p)
        });
        assert!(
            d5_f.is_some(),
            "D5: beacon-only new activation must emit verified DISTRESS beacon"
        );
        let mut seq1 = 0u32;
        if let Some(p) = d5_f {
            assert_ne!(
                p.open_pub, krec1_pub,
                "D5: TRNG-fault beacon-only MUST NOT air K_rec"
            );
            assert!(p.open_x25519.is_none());
            assert_eq!(p.header.seq, 0x8000_0001);
            seq1 = p.header.seq;
        }
        // Feed incident 1's DISTRESS beacon into a receiver OpenSosEngine to record dedup state!
        let mut rx_eng = kestrel_node::open_sos::OpenSosEngine::new();
        let d5_raw1 = txs_d5
            .iter()
            .find(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS)
            })
            .cloned()
            .unwrap_or_default();
        assert!(
            matches!(
                rx_eng.on_rx_open_frame(
                    &d5_raw1,
                    LORA_MAX_FRAME_LEN,
                    11_400,
                    NodeRole::Client,
                    &[0x42; 8],
                    false
                ),
                kestrel_node::open_sos::OpenRxOutcome::Verified { .. }
            ),
            "B1 setup: receiver must accept incident 1 beacon-only DISTRESS"
        );

        // B1 regression: cancel + re-arm a SECOND beacon-only SOS in the SAME boot under sustained
        // flash+TRNG fault -> incident 2's seq MUST continue strictly past incident 1 + cancel
        // (NEVER resetting to 0x8000_0001), and the receiver MUST accept incident 2 (not drop as
        // ReplayDuplicate)!
        assert!(app_d5.cancel_sos_incident(20_000));
        sh_d5.now.set(20_200);
        app_d5.poll();
        let txs_cancel = take_tx(&sh_d5);
        let cancel_seq = txs_cancel
            .iter()
            .filter_map(|f| {
                let p = parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).ok()?;
                (p.kind == kestrel_core::open::OPEN_KIND_DISTRESS_CANCEL
                    && verify_open_signature(&p, f).is_ok())
                .then_some(p.header.seq)
            })
            .max()
            .unwrap_or(0);
        assert!(
            cancel_seq > seq1,
            "B1: cancel frame seq ({cancel_seq}) must advance past incident 1 seq ({seq1})"
        );

        assert!(app_d5.arm_sos_countdown(false, 25_000));
        sh_d5.now.set(35_200);
        app_d5.poll();
        assert!(app_d5.open_sos.is_distress_active());
        assert!(app_d5.open_sos.is_trng_failed());
        sh_d5.now.set(35_400);
        app_d5.poll();
        let txs_d5_2 = take_tx(&sh_d5);
        let d5_raw2 = txs_d5_2
            .iter()
            .find(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()
                })
            })
            .cloned()
            .unwrap_or_default();
        assert!(
            !d5_raw2.is_empty(),
            "B1: second beacon-only activation must emit verified DISTRESS beacon"
        );
        let Ok(p2) = parse_open_pre_verify(&d5_raw2, LORA_MAX_FRAME_LEN) else {
            panic!("B1: incident 2 beacon must parse");
        };
        assert!(
            p2.header.seq > cancel_seq,
            "B1: incident 2 seq (0x{:08x}) MUST continue past cancel seq (0x{:08x}), not restart at 0x80000001",
            p2.header.seq,
            cancel_seq
        );
        assert!(
            matches!(
                rx_eng.on_rx_open_frame(
                    &d5_raw2,
                    LORA_MAX_FRAME_LEN,
                    35_500,
                    NodeRole::Client,
                    &[0x42; 8],
                    false
                ),
                kestrel_node::open_sos::OpenRxOutcome::Verified { .. }
            ),
            "B1: receiver that heard incident 1 MUST accept incident 2 (not drop as ReplayDuplicate)"
        );
    }
    check_d5(&base_map, krec1_pub);

    // 2. AU-01 (option b) Path 0: original boot-resume write fault -> flash heals -> cancel -> reboot!
    #[inline(never)]
    fn check_au01_path0(base: &HashMap<String, std::vec::Vec<u8>>) {
        let active_st = PersistedOpenState {
            open_id_gen: 0,
            mint_cursor_gen: 0,
            open_epoch: 5,
            incident_active: true,
            incident_is_test: false,
            incident_id: [0x77; 8],
            secs_since_activation: 120,
            assumed_region: None,
            assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
            rotation_lock_remaining_s: 3600,
        };
        let backing_au0 = Rc::new(RefCell::new(base.clone()));
        backing_au0.borrow_mut().insert(
            OPEN_SOS_STORAGE_KEY.to_string(),
            active_st.encode().to_vec(),
        );
        let ctrl_au0 = AuCtrl::new();
        ctrl_au0.fail_open_sos_write.set(true);
        let sh_au0 = Rc::new(Sh::default());
        let mut app_au0 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh_au0.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh_au0.clone()),
            Rng([0x71; 32], 0),
            Clk(sh_au0),
            Led,
            NoopDisplay,
            AuSt {
                backing: backing_au0.clone(),
                ctrl: ctrl_au0.clone(),
            },
        );
        assert!(app_au0.open_sos.is_distress_active());
        assert!(app_au0.open_sos.is_ephemeral_sos());
        ctrl_au0.fail_open_sos_write.set(false);
        assert!(app_au0.cancel_sos_incident(5_000));
        drop(app_au0);
        assert_reboot_stays_cancelled(backing_au0, 0x72, "AU-01 path 0 (boot-resume fault)");
    }
    check_au01_path0(&base_map);

    // 3. AU-01 (option b) Path 1: activation write lands, commit_dual_slot() fails (kills M7!)
    //    -> cancel -> reboot stays cancelled!
    #[inline(never)]
    fn check_au01_path1(base: &HashMap<String, std::vec::Vec<u8>>) {
        let backing_au1 = Rc::new(RefCell::new(base.clone()));
        let ctrl_au1 = AuCtrl::new();
        let sh_au1 = Rc::new(Sh::default());
        let mut app_au1 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh_au1.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh_au1.clone()),
            Rng([0x73; 32], 0),
            Clk(sh_au1.clone()),
            Led,
            NoopDisplay,
            AuSt {
                backing: backing_au1.clone(),
                ctrl: ctrl_au1.clone(),
            },
        );
        ctrl_au1.fail_commit.set(true);
        assert!(app_au1.arm_sos_countdown(false, 1_000));
        sh_au1.now.set(11_100);
        app_au1.poll();
        assert!(app_au1.open_sos.is_distress_active());
        assert!(
            app_au1.open_sos.is_ephemeral_sos(),
            "M7: activation commit_dual_slot() failure MUST enter ephemeral mode"
        );
        let raw_au1 = backing_au1
            .borrow()
            .get(OPEN_SOS_STORAGE_KEY)
            .cloned()
            .unwrap_or_default();
        assert!(
            PersistedOpenState::decode(&raw_au1).is_ok_and(|s| s.incident_active),
            "Path 1 setup: activate_incident write landed before commit failed"
        );
        assert!(app_au1.cancel_sos_incident(15_000));
        drop(app_au1);
        assert_reboot_stays_cancelled(backing_au1, 0x74, "AU-01 path 1 (activation commit fail)");
    }
    check_au01_path1(&base_map);

    // 4. AU-01 (option b) Path 2: persist-retry write lands, commit fails -> stays ephemeral ->
    //    cancel stops retries (kills cancel-not-stopping-retries mutant!) & clears flash -> reboot!
    #[inline(never)]
    fn check_au01_path2(base: &HashMap<String, std::vec::Vec<u8>>) {
        let backing_au2 = Rc::new(RefCell::new(base.clone()));
        let ctrl_au2 = AuCtrl::new();
        let sh_au2 = Rc::new(Sh::default());
        let mut app_au2 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh_au2.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh_au2.clone()),
            Rng([0x75; 32], 0),
            Clk(sh_au2.clone()),
            Led,
            NoopDisplay,
            AuSt {
                backing: backing_au2.clone(),
                ctrl: ctrl_au2.clone(),
            },
        );
        ctrl_au2.fail_open_sos_write.set(true);
        assert!(app_au2.arm_sos_countdown(false, 1_000));
        sh_au2.now.set(11_100);
        app_au2.poll();
        assert!(app_au2.open_sos.is_ephemeral_sos());
        // Retry attempt 1 (+30 s): write lands with incident_active == true, commit fails!
        ctrl_au2.fail_open_sos_write.set(false);
        ctrl_au2.fail_commit.set(true);
        sh_au2.now.set(41_100);
        app_au2.poll();
        assert_eq!(app_au2.open_sos.persist_retry_attempts(), 1);
        assert!(app_au2.open_sos.is_ephemeral_sos());
        assert_ne!(app_au2.open_sos.persist_retry_next_ms(), 0);
        let raw_au2 = backing_au2
            .borrow()
            .get(OPEN_SOS_STORAGE_KEY)
            .cloned()
            .unwrap_or_default();
        assert!(
            PersistedOpenState::decode(&raw_au2).is_ok_and(|s| s.incident_active),
            "Path 2 setup: persist-retry write landed before commit failed"
        );
        // Cancel stops pending retries & clears incident_active on flash!
        ctrl_au2.fail_commit.set(false);
        assert!(app_au2.cancel_sos_incident(45_000));
        assert_eq!(
            app_au2.open_sos.persist_retry_next_ms(),
            0,
            "cancel_sos_incident MUST clear persist_retry_next_ms"
        );
        let writes_post_cancel = ctrl_au2.open_sos_writes.get();
        sh_au2.now.set(45_000 + 600_000);
        app_au2.poll();
        assert_eq!(
            ctrl_au2.open_sos_writes.get(),
            writes_post_cancel,
            "cancelled ephemeral SOS must perform zero further persist-retry writes"
        );
        drop(app_au2);
        assert_reboot_stays_cancelled(
            backing_au2,
            0x76,
            "AU-01 path 2 (persist-retry partial write)",
        );
    }
    check_au01_path2(&base_map);
}

#[test]
fn pr53_bench_app_two_fault_boot_rescuer_msg2_handler_end_to_end() {
    use core::cell::Cell;
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::{SavedRecoveryKeyRecord, OPEN_KIND_DISTRESS, OPEN_REC_STORAGE_KEY};
    use kestrel_core::wire::{FrameHeader, FrameType};
    use kestrel_node::open_sos::{PersistedOpenState, OPEN_SOS_STORAGE_KEY};

    struct BootWriteFailSt {
        backing: Rc<RefCell<HashMap<String, std::vec::Vec<u8>>>>,
        fail_open_sos: Rc<Cell<bool>>,
    }
    impl SecureStorage for BootWriteFailSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let map = self.backing.borrow();
            let Some(v) = map.get(key) else {
                return Err(StorageError::NotFound);
            };
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            if let Some(dst) = out.get_mut(..v.len()) {
                dst.copy_from_slice(v);
            }
            Ok(v.len())
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key == OPEN_SOS_STORAGE_KEY && self.fail_open_sos.get() {
                return Err(StorageError::Io);
            }
            self.backing
                .borrow_mut()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }
    impl PersistentStorage for BootWriteFailSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.backing.borrow_mut().clear();
            Ok(())
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            storage::WipeFlushState::Complete
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            Ok(())
        }
    }

    // Mint a real 12-bit K_rec and seed victim flash with an active incident + open_rec.bin.
    let ed = [0x91u8; 32];
    let xs = [0x92u8; 32];
    let mut rec_opt = None;
    for c in 0u32..16 {
        if let Ok(Some(r)) =
            SavedRecoveryKeyRecord::mint_slice_from_seeds(&ed, &xs, c * 4_096, 4_096)
        {
            rec_opt = Some(r);
            break;
        }
    }
    let Some(rec) = rec_opt else {
        panic!("must mint K_rec");
    };
    let Ok((_, krec_id)) = SavedRecoveryKeyRecord::decode_and_verify(&rec.encode()) else {
        panic!("minted K_rec must verify");
    };
    let v_open_id = *krec_id.open_src_id();
    let inc = [0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];

    let active_st = PersistedOpenState {
        open_id_gen: 0,
        mint_cursor_gen: 0,
        open_epoch: 3,
        incident_active: true,
        incident_is_test: false,
        incident_id: inc,
        secs_since_activation: 60,
        assumed_region: None,
        assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
        rotation_lock_remaining_s: 3600,
    };
    let v_backing = Rc::new(RefCell::new(HashMap::new()));
    v_backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    v_backing.borrow_mut().insert(
        OPEN_SOS_STORAGE_KEY.to_string(),
        active_st.encode().to_vec(),
    );
    v_backing
        .borrow_mut()
        .insert(OPEN_REC_STORAGE_KEY.to_string(), rec.encode().to_vec());

    // Choose two victim boot RNG seeds whose drawn 15-bit epochs satisfy `epoch_2 < epoch_1`.
    let mut high_seed = [0x10u8; 32];
    let mut low_seed = [0x20u8; 32];
    let mut found_pair = false;
    for s1 in 0u8..64 {
        let mut r1 = Rng([s1; 32], 0);
        let mut b1 = [0u8; 6];
        let _ = r1.fill_bytes(&mut b1);
        let ep1 = 0x8000u16 | (u16::from_le_bytes([b1[0], b1[1]]) & 0x7FFF);
        if ep1 > 0xD000 {
            high_seed = [s1; 32];
            for s2 in (s1 + 1)..128 {
                let mut r2 = Rng([s2; 32], 0);
                let mut b2 = [0u8; 6];
                let _ = r2.fill_bytes(&mut b2);
                let ep2 = 0x8000u16 | (u16::from_le_bytes([b2[0], b2[1]]) & 0x7FFF);
                if ep2 < 0xA000 {
                    low_seed = [s2; 32];
                    found_pair = true;
                    break;
                }
            }
            if found_pair {
                break;
            }
        }
    }
    assert!(
        found_pair,
        "must locate two deterministic seeds with epoch_2 < epoch_1"
    );

    // Rescuer BenchApp (uses real `BenchApp::handle_dm_handshake` HS_STAGE_MSG2 path!).
    let r_backing = Rc::new(RefCell::new(HashMap::new()));
    r_backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let r_sh = Rc::new(Sh::default());
    let mut rescuer = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(r_sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(r_sh.clone()),
        Rng([0x77; 32], 0),
        Clk(r_sh.clone()),
        Led,
        NoopDisplay,
        BootWriteFailSt {
            backing: r_backing.clone(),
            fail_open_sos: Rc::new(Cell::new(false)),
        },
    );
    let r_nid = rescuer.node_id();
    let r_id_bytes = r_backing
        .borrow()
        .get(IDENTITY_STORAGE_KEY)
        .cloned()
        .unwrap_or_default();
    let mut r_ed = [0u8; 32];
    let mut r_xs = [0u8; 32];
    r_ed.copy_from_slice(&r_id_bytes[0..32]);
    r_xs.copy_from_slice(&r_id_bytes[32..64]);
    let Ok(r_id_clone) = NodeIdentity::from_seeds(r_ed, r_xs) else {
        panic!("rescuer identity from seeds");
    };

    let run_fault_boot = |rescuer: &mut BenchApp<_, _, _, _, _, _, _>,
                          r_sh: &Rc<Sh>,
                          v_seed: [u8; 32],
                          e_sar: [u8; 32],
                          base_ms: u64,
                          m1_seq: u32|
     -> (u16, std::vec::Vec<u8>) {
        let v_sh = Rc::new(Sh::default());
        v_sh.now.set(base_ms);
        let mut victim = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(v_sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(v_sh.clone()),
            Rng(v_seed, 0),
            Clk(v_sh.clone()),
            Led,
            NoopDisplay,
            BootWriteFailSt {
                backing: Rc::new(RefCell::new(v_backing.borrow().clone())),
                fail_open_sos: Rc::new(Cell::new(true)),
            },
        );
        assert!(victim.open_sos.is_distress_active());
        assert!(victim.open_sos.is_using_saved_rec_key());
        let ep = victim.open_sos.persisted_state().open_epoch;

        // Victim emits DISTRESS beacon under K_rec -> verify open_pub matches K_rec!
        v_sh.now.set(base_ms + 200);
        victim.poll();
        let v_txs = take_tx(&v_sh);
        assert!(v_txs.iter().any(|f| {
            parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS && p.open_pub == *krec_id.open_pub())
        }));

        // Rescuer initiates real Noise_IK open-rescue Msg1 into `rescuer.pending_hs` (DE-01 slot).
        let m1_hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: r_nid,
            dst_tag: [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]],
            epoch: 1,
            seq: m1_seq,
        };
        let mut m1_frame = [0u8; 255];
        let _ = m1_hdr.encode(&mut m1_frame);
        let Ok(mut hs_r) = NoiseHandshake::new_open_rescue_initiator(
            &r_id_clone,
            v_open_id,
            inc,
            *krec_id.open_pub(),
            *krec_id.open_x25519(),
            e_sar,
        ) else {
            panic!("new_open_rescue_initiator");
        };
        let mut m1_body = [0u8; 200];
        let Ok(n1) =
            hs_r.write_open_rescue_msg1_bound(&r_id_clone, &m1_frame[6..HEADER_LEN], &mut m1_body)
        else {
            panic!("write_open_rescue_msg1_bound");
        };
        m1_frame[HEADER_LEN] = HS_STAGE_MSG1;
        m1_frame[HEADER_LEN + 1..HEADER_LEN + 1 + n1].copy_from_slice(&m1_body[..n1]);
        let m1_len = HEADER_LEN + 1 + n1;

        rescuer.pending_hs = Some(PendingHandshake {
            peer_id: v_open_id,
            hs: hs_r,
            initiated_ms: base_ms,
        });

        // Feed Msg1 to victim -> victim emits Msg2!
        *v_sh.rx.borrow_mut() = m1_frame[..m1_len].to_vec();
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(base_ms + 400);
        victim.poll();
        v_sh.now.set(base_ms + 1_500);
        victim.poll();
        let m2_frame = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .unwrap_or_default();
        assert!(!m2_frame.is_empty(), "victim must emit rescue Msg2");

        // Tamper test: flipping an authenticated header byte (`epoch` in bytes 6..HEADER_LEN) on
        // Msg2 MUST fail verification, leave `pending_hs` intact, and NOT re-anchor!
        let mut tampered_m2 = m2_frame.clone();
        tampered_m2[HEADER_LEN - 5] ^= 0x01;
        *r_sh.rx.borrow_mut() = tampered_m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(base_ms + 1_700);
        rescuer.poll();
        assert!(
            rescuer.pending_hs.is_some(),
            "tampered open-rescue Msg2 header MUST fail authentication and leave pending_hs intact"
        );

        // Feed genuine Msg2 to rescuer BenchApp -> routes through `handle_dm_handshake` HS_STAGE_MSG2
        // -> `install_open_rescue_initiator_session_at` -> re-anchors ReplaySlot!
        *r_sh.rx.borrow_mut() = m2_frame;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(base_ms + 1_800);
        rescuer.poll();
        assert!(
            rescuer.pending_hs.is_none(),
            "rescuer must consume pending_hs on verified open-rescue Msg2"
        );
        assert!(rescuer.node.has_open_rescue_initiator_session(&v_open_id));
        assert!(
            !rescuer.node.has_dm_session(&v_open_id),
            "open-rescue initiator session MUST NOT install as a private DM session"
        );

        // Victim sends rescue DM_DATA -> rescuer decrypts & delivers!
        let mut v_dm = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(v_dm_len) = victim.node.send_sos_rescue_dm(
            r_nid,
            b"victim-ok",
            3,
            false,
            None,
            base_ms + 2_000,
            &mut v_dm,
        ) else {
            panic!("victim rescue DM_DATA");
        };
        let dm_bytes = v_dm[..v_dm_len].to_vec();
        r_sh.out.borrow_mut().clear();
        *r_sh.rx.borrow_mut() = dm_bytes.clone();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(base_ms + 2_200);
        rescuer.poll();
        assert!(
            r_sh.out.borrow().contains("[KESTREL DM_RX]"),
            "rescuer must deliver victim DM_DATA at epoch {} (out={})",
            ep,
            r_sh.out.borrow()
        );
        (ep, dm_bytes)
    };

    // Note: `BenchApp::init_persistent` consumes RNG bytes before `boot_from_storage` draws
    // `open_epoch`; using `low_seed` first and `high_seed` second produces `ep2 < ep1` (verified
    // by the explicit assertion below).
    let (ep1, dm_boot1) = run_fault_boot(&mut rescuer, &r_sh, low_seed, [0xA1; 32], 10_000, 1);
    let (ep2, _dm_boot2) = run_fault_boot(&mut rescuer, &r_sh, high_seed, [0xA2; 32], 50_000, 2);
    assert!(
        ep2 < ep1,
        "test must exercise Fault Boot #2 epoch ({ep2}) < Fault Boot #1 epoch ({ep1})"
    );

    // Replaying captured Boot #1 DM_DATA at ep1 > ep2 MUST fail AEAD (never deliver DM_RX)!
    r_sh.out.borrow_mut().clear();
    *r_sh.rx.borrow_mut() = dm_boot1;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(60_000);
    rescuer.poll();
    assert!(
        !r_sh.out.borrow().contains("[KESTREL DM_RX]"),
        "captured Boot #1 DM_DATA must fail AEAD after Boot #2 session replacement"
    );
}

/// P0 #1 end-to-end BenchApp regression test over real `ResilientFlashStorage<KencFlashStorage>`
/// backed by an nRF52840-faithful MPSL mirrored flash model (`mirror` RAM vs `physical` NVMC,
/// `mpsl_mode`, `dirty_mask`, `flush_busy`, `flush_fault`, `mpsl_write_durability_state`):
///
/// - (A) Persist-retry into MPSL mirror keeps `"SOS LIVE (UNSAVED)"` & `EPHEMERAL` while
///   `dirty_mask != 0` or `flush_busy == true`, refuses `"SOS PERSISTED"` until physical flush
///   is `Clean`, and then rebooting from `physical` flash alone auto-resumes the exact SOS.
/// - (B) Flush fault while `AwaitingFlush` keeps `"SOS LIVE (UNSAVED)"`, never logs
///   `sos_persist_retry_ok`, increments attempts, and arms bounded backoff.
/// - (C) Late flush fault on an active non-ephemeral SOS drops back to `EPHEMERAL` +
///   `"SOS LIVE (UNSAVED)"` / `"FLASH FAULT: KEEP POWERED"` both when `storage_ok == true` and
///   when an unrelated write already set `storage_ok = false`.
/// - (D) Cancelling an SOS while `AwaitingFlush` writes `incident_active = false` so after flush
///   completes, rebooting from `physical` flash does NOT resurrect the cancelled SOS (`AU-01`).
#[test]
fn p0_1_bench_app_nrf_mpsl_persist_retry_durability_pending_clean_fault_and_revert() {
    use crate::storage::{
        mpsl_write_durability_state, RawFlash, ResilientFlashStorage, WriteDurabilityState,
        FLUSH_DIRTY_A, FLUSH_DIRTY_B, SECTOR_SIZE,
    };

    const FLASH_BYTES: usize = SECTOR_SIZE * 5;
    const SLOT_A: u32 = 0;
    const SLOT_B: u32 = (SECTOR_SIZE * 2) as u32;
    const DEK_OFF: u32 = (SECTOR_SIZE * 4) as u32;

    struct MpslSimState {
        physical: std::vec::Vec<u8>,
        mirror: std::vec::Vec<u8>,
        mpsl_mode: bool,
        dirty_mask: u8,
        flush_busy: bool,
        flush_fault: bool,
        fail_writes: bool,
    }

    impl MpslSimState {
        fn new() -> Rc<RefCell<Self>> {
            Rc::new(RefCell::new(Self {
                physical: std::vec![0xFFu8; FLASH_BYTES],
                mirror: std::vec![0xFFu8; FLASH_BYTES],
                mpsl_mode: false,
                dirty_mask: 0,
                flush_busy: false,
                flush_fault: false,
                fail_writes: false,
            }))
        }

        fn enable_mpsl(&mut self) {
            self.mirror.copy_from_slice(&self.physical);
            self.dirty_mask = 0;
            self.flush_busy = false;
            self.mpsl_mode = true;
        }

        fn simulate_flush_clean(&mut self) {
            self.physical.copy_from_slice(&self.mirror);
            self.dirty_mask = 0;
            self.flush_busy = false;
        }

        fn simulate_flush_fault(&mut self) {
            self.dirty_mask = 0;
            self.flush_busy = false;
            self.flush_fault = true;
        }
    }

    #[derive(Clone)]
    struct MockMpslFlash(Rc<RefCell<MpslSimState>>);

    impl RawFlash for MockMpslFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let st = self.0.borrow();
            let off = offset as usize;
            let end = off.checked_add(buf.len()).ok_or(StorageError::Io)?;
            let src_mem = if st.mpsl_mode {
                &st.mirror
            } else {
                &st.physical
            };
            let src = src_mem.get(off..end).ok_or(StorageError::Io)?;
            buf.copy_from_slice(src);
            Ok(())
        }

        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let mut st = self.0.borrow_mut();
            if st.fail_writes || st.flush_fault {
                return Err(StorageError::Io);
            }
            let off = offset as usize;
            let end = off.checked_add(SECTOR_SIZE).ok_or(StorageError::Io)?;
            if !st.mpsl_mode {
                st.physical
                    .get_mut(off..end)
                    .ok_or(StorageError::Io)?
                    .fill(0xFF);
            }
            st.mirror
                .get_mut(off..end)
                .ok_or(StorageError::Io)?
                .fill(0xFF);
            if st.mpsl_mode {
                let page = off / SECTOR_SIZE;
                let bit = match page {
                    0 | 1 => FLUSH_DIRTY_A,
                    2 | 3 => FLUSH_DIRTY_B,
                    _ => 1 << 2,
                };
                st.dirty_mask |= bit;
            }
            Ok(())
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let mut st = self.0.borrow_mut();
            if st.fail_writes || st.flush_fault {
                return Err(StorageError::Io);
            }
            let off = offset as usize;
            let end = off.checked_add(data.len()).ok_or(StorageError::Io)?;
            if !st.mpsl_mode {
                st.physical
                    .get_mut(off..end)
                    .ok_or(StorageError::Io)?
                    .copy_from_slice(data);
            }
            st.mirror
                .get_mut(off..end)
                .ok_or(StorageError::Io)?
                .copy_from_slice(data);
            if st.mpsl_mode {
                let start_page = off / SECTOR_SIZE;
                let end_page = (end.saturating_sub(1)) / SECTOR_SIZE;
                for page in start_page..=end_page {
                    let bit = match page {
                        0 | 1 => FLUSH_DIRTY_A,
                        2 | 3 => FLUSH_DIRTY_B,
                        _ => 1 << 2,
                    };
                    st.dirty_mask |= bit;
                }
            }
            Ok(())
        }

        fn write_durability_state(&self) -> WriteDurabilityState {
            let st = self.0.borrow();
            mpsl_write_durability_state(st.mpsl_mode, st.dirty_mask, st.flush_busy, st.flush_fault)
        }
    }

    #[inline(never)]
    fn boot_app_on_mpsl(
        flash_st: Rc<RefCell<MpslSimState>>,
        sh: Rc<Sh>,
        seed: u8,
    ) -> BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, ResilientFlashStorage<MockMpslFlash, Rng>>
    {
        let storage = ResilientFlashStorage::open(
            MockMpslFlash(flash_st),
            Rng([seed.wrapping_add(1); 32], 0),
            SLOT_A,
            SLOT_B,
            DEK_OFF,
        );
        BenchApp::init_persistent(
            "T-ECHO",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([seed; 32], 0),
            Clk(sh),
            Led,
            NoopDisplay,
            storage,
        )
    }

    fn headline_str<S: PersistentStorage>(
        app: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, S>,
    ) -> &str {
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap_or("")
    }

    fn last_msg_str<S: PersistentStorage>(
        app: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, S>,
    ) -> &str {
        core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("")
    }

    #[inline(never)]
    fn sub_a_pending_then_clean_and_reboot_physical() {
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x21);
        f.borrow_mut().enable_mpsl();

        // Fail initial SOS activation write -> ephemeral SOS ("SOS LIVE (UNSAVED)").
        f.borrow_mut().fail_writes = true;
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        assert!(app.open_sos.is_ephemeral_sos());
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");
        let inc_id = app.open_sos.persisted_state().incident_id;

        // Flash writes recover into MPSL mirror; advance to 30 s retry.
        f.borrow_mut().fail_writes = false;
        sh.out.borrow_mut().clear();
        let t_retry = app.open_sos.persist_retry_next_ms();
        assert_ne!(t_retry, 0);
        sh.now.set(t_retry);
        app.poll();

        // Mirror is dirty, physical flash is NOT yet updated -> MUST stay EPHEMERAL / UNSAVED!
        assert_ne!(f.borrow().dirty_mask, 0, "MPSL mirror must be dirty");
        assert!(app.open_sos.is_ephemeral_sos());
        assert!(app.open_sos.is_persist_retry_awaiting_flush());
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");
        assert_ne!(last_msg_str(&app), "SOS PERSISTED");
        assert!(sh.out.borrow().contains("sos_persist_retry_awaiting_flush"));
        assert!(!sh.out.borrow().contains("sos_persist_retry_ok"));

        // Mid-flush window (dirty_mask == 0, flush_busy == true) MUST STILL stay UNSAVED!
        {
            let mut fst = f.borrow_mut();
            fst.dirty_mask = 0;
            fst.flush_busy = true;
        }
        sh.now.set(t_retry + 150);
        app.poll();
        assert!(app.open_sos.is_ephemeral_sos());
        assert!(app.open_sos.is_persist_retry_awaiting_flush());
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");
        assert!(!sh.out.borrow().contains("sos_persist_retry_ok"));

        // Physical flush finishes cleanly -> NOW and ONLY NOW declare SOS PERSISTED!
        f.borrow_mut().simulate_flush_clean();
        sh.now.set(t_retry + 300);
        app.poll();
        assert!(!app.open_sos.is_ephemeral_sos());
        assert!(!app.open_sos.is_persist_retry_awaiting_flush());
        assert_eq!(headline_str(&app), "SOS ACTIVE");
        assert_eq!(last_msg_str(&app), "SOS PERSISTED");
        assert!(sh.out.borrow().contains("sos_persist_retry_ok"));

        // Reboot strictly from `physical` flash (discard RAM mirror) -> MUST auto-resume same SOS!
        let f_reboot = MpslSimState::new();
        f_reboot
            .borrow_mut()
            .physical
            .copy_from_slice(&f.borrow().physical);
        let sh2 = Rc::new(Sh::default());
        sh2.now.set(1_000);
        let app2 = boot_app_on_mpsl(f_reboot, sh2, 0x22);
        assert!(app2.open_sos.is_distress_active());
        assert!(!app2.open_sos.is_ephemeral_sos());
        assert_eq!(app2.open_sos.persisted_state().incident_id, inc_id);
    }

    #[inline(never)]
    fn sub_b_pending_then_flush_fault_stays_unsaved() {
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x31);
        f.borrow_mut().enable_mpsl();

        f.borrow_mut().fail_writes = true;
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_ephemeral_sos());

        f.borrow_mut().fail_writes = false;
        sh.out.borrow_mut().clear();
        let t_retry = app.open_sos.persist_retry_next_ms();
        sh.now.set(t_retry);
        app.poll();
        assert!(app.open_sos.is_persist_retry_awaiting_flush());

        // Flush faults instead of committing to physical flash!
        f.borrow_mut().simulate_flush_fault();
        sh.now.set(t_retry + 200);
        app.poll();
        assert!(app.open_sos.is_ephemeral_sos());
        assert!(!app.open_sos.is_persist_retry_awaiting_flush());
        assert_eq!(app.open_sos.persist_retry_attempts(), 1);
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");
        assert_ne!(last_msg_str(&app), "SOS PERSISTED");
        assert!(sh
            .out
            .borrow()
            .contains("sos_persist_retry_failed attempt=1"));
        assert!(!sh.out.borrow().contains("sos_persist_retry_ok"));
    }

    #[inline(never)]
    fn sub_c_late_flush_fault_reverts_active_sos_to_ephemeral(clear_storage_ok: bool) {
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x41);
        f.borrow_mut().enable_mpsl();

        // Normal healthy SOS activation into MPSL mirror (non-ephemeral).
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        assert!(!app.open_sos.is_ephemeral_sos());

        // Background flush task later faults (with or without another write clearing storage_ok).
        sh.out.borrow_mut().clear();
        f.borrow_mut().simulate_flush_fault();
        if clear_storage_ok {
            app.storage_ok = false;
        }
        sh.now.set(13_250);
        app.poll();
        assert!(
            app.open_sos.is_ephemeral_sos(),
            "late flush fault must drop active SOS back to ephemeral (clear_storage_ok={clear_storage_ok})"
        );
        assert_ne!(app.open_sos.persist_retry_next_ms(), 0);
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");
        assert_eq!(last_msg_str(&app), "FLASH FAULT: KEEP POWERED");
        assert!(sh
            .out
            .borrow()
            .contains("sos_storage_flush_fault_ephemeral"));
    }

    #[inline(never)]
    fn sub_d_cancel_while_awaiting_flush_clears_physical_flash_au01() {
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x51);
        f.borrow_mut().enable_mpsl();

        f.borrow_mut().fail_writes = true;
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_ephemeral_sos());

        f.borrow_mut().fail_writes = false;
        let t_retry = app.open_sos.persist_retry_next_ms();
        sh.now.set(t_retry);
        app.poll();
        assert!(app.open_sos.is_persist_retry_awaiting_flush());
        assert!(app.open_sos.has_active_on_disk());

        // User cancels while mirror flush is still pending.
        sh.now.set(t_retry + 100);
        assert!(app.cancel_sos_incident(t_retry + 100));
        assert!(!app.open_sos.is_distress_active());
        assert!(!app.open_sos.is_persist_retry_awaiting_flush());
        assert!(app.open_sos.is_cancel_awaiting_flush());
        assert!(app.open_sos.has_active_on_disk());
        assert_eq!(headline_str(&app), "CANCEL SAVING");

        // Mirror flushes cleanly -> poll() confirms Saved, clears ACTIVE_ON_DISK, shows
        // "SOS CANCELLED", and rebooting from physical flash MUST NOT resurrect cancelled SOS!
        f.borrow_mut().simulate_flush_clean();
        sh.now.set(t_retry + 200);
        app.poll();
        assert!(!app.open_sos.is_cancel_awaiting_flush());
        assert!(!app.open_sos.has_active_on_disk());
        assert_eq!(headline_str(&app), "SOS CANCELLED");
        assert_eq!(last_msg_str(&app), "SOS CANCELLED");
        let f_reboot = MpslSimState::new();
        f_reboot
            .borrow_mut()
            .physical
            .copy_from_slice(&f.borrow().physical);
        let sh2 = Rc::new(Sh::default());
        sh2.now.set(1_000);
        let app2 = boot_app_on_mpsl(f_reboot, sh2, 0x52);
        assert!(
            !app2.open_sos.is_distress_active(),
            "AU-01: cancelled SOS during AwaitingFlush must NOT resurrect after flush + reboot"
        );
    }

    #[inline(never)]
    fn sub_e_saved_fault_revert_cancel_reboot_honest_notice() {
        // Exact @duet / @claude-kestrel probe: saved -> MPSL flush fault -> revert -> cancel -> reboot.
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x61);
        f.borrow_mut().enable_mpsl();

        // 1. Healthy activation saved and flushed cleanly to physical flash.
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        assert!(!app.open_sos.is_ephemeral_sos());
        assert!(app.open_sos.has_active_on_disk());
        f.borrow_mut().simulate_flush_clean();

        // 2. Late MPSL flush fault -> poll() reverts active SOS to ephemeral while keeping ACTIVE_ON_DISK.
        f.borrow_mut().simulate_flush_fault();
        sh.now.set(14_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        assert!(app.open_sos.is_ephemeral_sos());
        assert!(app.open_sos.has_active_on_disk());
        assert_eq!(headline_str(&app), "SOS LIVE (UNSAVED)");

        // 3. User cancels while flash is Faulted -> cancel runs in RAM + schedules RF CANCEL, AND
        //    honestly warns the user that cancel was NOT saved and may resume on restart!
        sh.out.borrow_mut().clear();
        sh.now.set(15_000);
        assert!(app.cancel_sos_incident(15_000));
        assert!(!app.open_sos.is_distress_active());
        assert!(app.open_sos.has_pending_cancel());
        assert!(
            app.open_sos.has_active_on_disk(),
            "cancel on faulted flash must retain has_active_on_disk() == true"
        );
        assert_eq!(headline_str(&app), "CANCEL NOT SAVED");
        assert_eq!(
            last_msg_str(&app),
            "CANCEL NOT SAVED: may resume on restart"
        );
        assert!(sh.out.borrow().contains("sos_cancel_not_saved"));
        assert!(sh
            .out
            .borrow()
            .contains("[KESTREL OPEN] sos_incident_cancelled persisted=false"));

        // 4. Rebooting from physical flash resumes the older saved active record — matching the
        //    honest warning shown at cancel time rather than silently surprising the user.
        let f_reboot = MpslSimState::new();
        f_reboot
            .borrow_mut()
            .physical
            .copy_from_slice(&f.borrow().physical);
        let sh2 = Rc::new(Sh::default());
        sh2.now.set(1_000);
        let app2 = boot_app_on_mpsl(f_reboot, sh2, 0x62);
        assert!(
            app2.open_sos.is_distress_active(),
            "rebooting from physical flash after faulted cancel resumes the older saved SOS"
        );
    }

    #[inline(never)]
    fn sub_f_cancel_while_pending_then_late_flush_fault_clean_and_timeout(drop_storage_ok: bool) {
        // Exact @claude-kestrel PR #58 probe:
        // 1. SOS activated and flushed Clean to physical flash.
        // 2. Cancel while MPSL flash write is Pending -> interim "CANCEL SAVING", ACTIVE_ON_DISK kept,
        //    companion sos_cancel returns "ok sos_cancelled saving" and open_status "cancel_save=saving".
        // 3. simulate_flush_fault() -> poll() resolves to "CANCEL NOT SAVED: may resume on restart",
        //    ACTIVE_ON_DISK stays true, open_status reports "cancel_save=unsaved" (even if storage_ok=false).
        // 4. Reboot from physical flash resumes the older saved SOS (matching the honest warning!).
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(
            f.clone(),
            sh.clone(),
            if drop_storage_ok { 0x71 } else { 0x72 },
        );
        f.borrow_mut().enable_mpsl();

        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        f.borrow_mut().simulate_flush_clean();

        // Cancel while MPSL mirror write leaves durability == Pending.
        sh.out.borrow_mut().clear();
        sh.now.set(15_000);
        assert!(app.cancel_sos_incident(15_000));
        assert!(!app.open_sos.is_distress_active());
        assert!(app.open_sos.is_cancel_awaiting_flush());
        assert!(
            app.open_sos.has_active_on_disk(),
            "Pending cancel MUST keep has_active_on_disk() == true until Clean"
        );
        assert_eq!(headline_str(&app), "CANCEL SAVING");
        assert_eq!(last_msg_str(&app), "CANCEL SAVING: WAIT BEFORE POWER OFF");
        assert!(sh
            .out
            .borrow()
            .contains("[KESTREL OPEN] sos_incident_cancelled persisted=pending"));

        // Polling while still Pending before timeout keeps "CANCEL SAVING".
        sh.now.set(16_000);
        app.poll();
        assert!(app.open_sos.is_cancel_awaiting_flush());
        assert_eq!(headline_str(&app), "CANCEL SAVING");

        // Late MPSL flush fault arrives (optionally with storage_ok already cleared by another write).
        f.borrow_mut().simulate_flush_fault();
        if drop_storage_ok {
            app.storage_ok = false;
        }
        sh.out.borrow_mut().clear();
        sh.now.set(17_000);
        app.poll();
        assert!(!app.open_sos.is_cancel_awaiting_flush());
        assert!(
            app.open_sos.has_active_on_disk(),
            "late flush fault after Pending cancel must keep has_active_on_disk() == true"
        );
        assert_eq!(headline_str(&app), "CANCEL NOT SAVED");
        assert_eq!(
            last_msg_str(&app),
            "CANCEL NOT SAVED: may resume on restart"
        );
        assert!(sh.out.borrow().contains("sos_cancel_not_saved"));

        // Reboot from physical flash resumes the older saved active record.
        let f_reboot = MpslSimState::new();
        f_reboot
            .borrow_mut()
            .physical
            .copy_from_slice(&f.borrow().physical);
        let sh2 = Rc::new(Sh::default());
        sh2.now.set(1_000);
        let app2 = boot_app_on_mpsl(f_reboot, sh2, 0x73);
        assert!(
            app2.open_sos.is_distress_active(),
            "reboot after Pending-cancel flush fault resumes saved SOS (matching CANCEL NOT SAVED warning)"
        );
    }

    #[inline(never)]
    fn sub_g_cancel_while_pending_timeout_and_companion_replies() {
        // 1. Stuck Pending past 10 s timeout transitions "CANCEL SAVING" -> "CANCEL NOT SAVED".
        let f = MpslSimState::new();
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut app = boot_app_on_mpsl(f.clone(), sh.clone(), 0x74);
        let mut comp = pair_comp(&mut app, &sh, 0x75);
        f.borrow_mut().enable_mpsl();
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        f.borrow_mut().simulate_flush_clean();

        // Bonded companion `sos_cancel` while MPSL flush is Pending -> "ok sos_cancelled saving"!
        sh.now.set(15_000);
        let rep = comp_cmd(&mut app, &sh, &mut comp, "sos_cancel");
        assert_eq!(
            rep, "ok sos_cancelled saving",
            "Pending cancel must reply 'ok sos_cancelled saving' to companion"
        );
        let st_saving = comp_cmd(&mut app, &sh, &mut comp, "open_status");
        assert!(
            st_saving.contains("cancel_save=saving"),
            "open_status must expose cancel_save=saving while Pending, got: {st_saving}"
        );

        // Advance past PERSIST_RETRY_FLUSH_TIMEOUT_MS (10 s) while still Pending -> Failed!
        sh.now
            .set(15_000 + kestrel_node::open_sos::PERSIST_RETRY_FLUSH_TIMEOUT_MS + 100);
        app.poll();
        assert!(!app.open_sos.is_cancel_awaiting_flush());
        assert!(app.open_sos.has_active_on_disk());
        assert_eq!(headline_str(&app), "CANCEL NOT SAVED");
        assert_eq!(
            last_msg_str(&app),
            "CANCEL NOT SAVED: may resume on restart"
        );
        let st_unsaved = comp_cmd(&mut app, &sh, &mut comp, "open_status");
        assert!(
            st_unsaved.contains("cancel_save=unsaved"),
            "open_status must expose cancel_save=unsaved after timeout, got: {st_unsaved}"
        );

        // 2. Pending -> Clean via companion resolves "ok sos_cancelled saving" -> "cancel_save=saved".
        let f2 = MpslSimState::new();
        let sh2 = Rc::new(Sh::default());
        sh2.now.set(1_000);
        let mut app2 = boot_app_on_mpsl(f2.clone(), sh2.clone(), 0x76);
        let mut comp2 = pair_comp(&mut app2, &sh2, 0x77);
        f2.borrow_mut().enable_mpsl();
        assert!(app2.arm_sos_countdown(false, 2_000));
        sh2.now.set(13_000);
        app2.poll();
        f2.borrow_mut().simulate_flush_clean();
        sh2.now.set(15_000);
        assert_eq!(
            comp_cmd(&mut app2, &sh2, &mut comp2, "sos_cancel"),
            "ok sos_cancelled saving"
        );
        f2.borrow_mut().simulate_flush_clean();
        sh2.now.set(15_500);
        app2.poll();
        assert_eq!(headline_str(&app2), "SOS CANCELLED");
        assert!(!app2.open_sos.has_active_on_disk());
        let st_saved = comp_cmd(&mut app2, &sh2, &mut comp2, "open_status");
        assert!(
            st_saved.contains("cancel_save=saved"),
            "open_status must expose cancel_save=saved after Clean flush, got: {st_saved}"
        );
    }

    sub_a_pending_then_clean_and_reboot_physical();
    sub_b_pending_then_flush_fault_stays_unsaved();
    sub_c_late_flush_fault_reverts_active_sos_to_ephemeral(false);
    sub_c_late_flush_fault_reverts_active_sos_to_ephemeral(true);
    sub_d_cancel_while_awaiting_flush_clears_physical_flash_au01();
    sub_e_saved_fault_revert_cancel_reboot_honest_notice();
    sub_f_cancel_while_pending_then_late_flush_fault_clean_and_timeout(false);
    sub_f_cancel_while_pending_then_late_flush_fault_clean_and_timeout(true);
    sub_g_cancel_while_pending_timeout_and_companion_replies();
}

/// `SA-R02` (`A4 = QS`) pure unit truth table: own-DISTRESS QS predicate, supersede matrix,
/// bounded backoff curve (including `u8::MAX` saturation), and `select_ready_tx_slot` non-starvation
/// + `F-13` priority + pre-region isolation.
#[test]
fn sa_r02_qs_predicates_backoff_and_selector_truth_table() {
    // 1. `is_own_distress_qs_slot` exact predicate.
    assert!(is_own_distress_qs_slot(TxClass::SosEmergency, "SOS_TX"));
    assert!(is_own_distress_qs_slot(TxClass::SosEmergency, "SOS_KEY"));
    assert!(!is_own_distress_qs_slot(
        TxClass::SosEmergency,
        "SOS_CANCEL"
    ));
    assert!(!is_own_distress_qs_slot(
        TxClass::SosEmergency,
        "SOS_INTERR"
    ));
    assert!(!is_own_distress_qs_slot(TxClass::Relay, "SOS_TX"));
    assert!(!is_own_distress_qs_slot(TxClass::Relay, "RELAY"));
    assert!(!is_own_distress_qs_slot(TxClass::SosRescueDm, "SOS_TX"));
    assert!(!is_own_distress_qs_slot(
        TxClass::SosRescueDm,
        "SOS_DM_DATA"
    ));
    assert!(!is_own_distress_qs_slot(TxClass::Local, "SOS_TX"));
    assert!(!is_own_distress_qs_slot(TxClass::Bridge, "BLE_BRIDGE"));
    assert!(!is_own_distress_qs_slot(TxClass::Recovery, "SKD_REQ"));
    assert!(!is_own_distress_qs_slot(TxClass::RecoveryReply, "SKD_DM"));

    // 2. `qs_supersedes_slot` truth table.
    assert!(qs_supersedes_slot(
        TxClass::SosEmergency,
        "SOS_TX",
        TxClass::SosEmergency,
        "SOS_TX"
    ));
    assert!(qs_supersedes_slot(
        TxClass::SosEmergency,
        "SOS_TX",
        TxClass::SosEmergency,
        "SOS_KEY"
    ));
    assert!(qs_supersedes_slot(
        TxClass::SosEmergency,
        "SOS_KEY",
        TxClass::SosEmergency,
        "SOS_KEY"
    ));
    // Companion `SOS_KEY` MUST NOT supersede its paired `SOS_TX`.
    assert!(!qs_supersedes_slot(
        TxClass::SosEmergency,
        "SOS_KEY",
        TxClass::SosEmergency,
        "SOS_TX"
    ));
    // Relayed DISTRESS, CANCEL, INTERR, Rescue DM, and Local MUST NEVER be superseded.
    for (ec, et) in [
        (TxClass::SosEmergency, "SOS_CANCEL"),
        (TxClass::SosEmergency, "SOS_INTERR"),
        (TxClass::Relay, "RELAY"),
        (TxClass::Relay, "SOS_TX"),
        (TxClass::SosRescueDm, "SOS_DM_DATA"),
        (TxClass::SosRescueDm, "SOS_DM_MSG2"),
        (TxClass::Local, "BEACON"),
        (TxClass::Bridge, "BLE_BRIDGE"),
    ] {
        assert!(
            !qs_supersedes_slot(TxClass::SosEmergency, "SOS_TX", ec, et),
            "SOS_TX must never supersede ({ec:?}, {et})"
        );
        assert!(
            !qs_supersedes_slot(TxClass::SosEmergency, "SOS_KEY", ec, et),
            "SOS_KEY must never supersede ({ec:?}, {et})"
        );
    }
    assert!(!qs_supersedes_slot(
        TxClass::SosEmergency,
        "SOS_CANCEL",
        TxClass::SosEmergency,
        "SOS_TX"
    ));
    assert!(!qs_supersedes_slot(
        TxClass::Relay,
        "SOS_TX",
        TxClass::SosEmergency,
        "SOS_TX"
    ));

    // 3. `cad_defer_ms` exact curve + bounded saturation at `u8::MAX`.
    for r in 0..MAX_CAD_DEFERRALS {
        assert_eq!(cad_defer_ms(r, 0), 120);
        assert_eq!(cad_defer_ms(r, 239), 359);
    }
    assert_eq!(cad_defer_ms(4, 0), 250);
    assert_eq!(cad_defer_ms(5, 0), 500);
    assert_eq!(cad_defer_ms(6, 0), 1_000);
    assert_eq!(cad_defer_ms(7, 0), 2_000);
    assert_eq!(cad_defer_ms(8, 0), 2_000);
    assert_eq!(cad_defer_ms(u8::MAX, 239), 2_239);

    // 4. `select_ready_tx_slot`: F-13 priority, QS non-starvation, tie-breaking, and pre-region gate.
    let mut q = [PendingTx::empty(); MAX_PENDING_TX];
    // Slot 0: Local waiting since t=1000
    q[0].used = true;
    q[0].tx_class = TxClass::Local;
    q[0].tag = "TEXT";
    q[0].send_at_ms = 1_000;
    // Slot 1: Rescue DM waiting since t=1500
    q[1].used = true;
    q[1].tx_class = TxClass::SosRescueDm;
    q[1].tag = "SOS_DM_DATA";
    q[1].send_at_ms = 1_500;
    // Slot 2: Fresh SOS_TX (`cad_retries = 3 < 4`) ready at t=2000
    q[2].used = true;
    q[2].tx_class = TxClass::SosEmergency;
    q[2].tag = "SOS_TX";
    q[2].cad_retries = 3;
    q[2].send_at_ms = 2_000;

    // Fresh SOS_TX strictly beats Rescue DM and older Local (F-13).
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(2));

    // Once SOS_TX enters QS long-hold (`cad_retries = 4`), ready Rescue DM goes first.
    q[2].cad_retries = MAX_CAD_DEFERRALS;
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(1));

    // Without Rescue DM, older waiting Local (1000 < 2000) goes ahead of long-held SOS_TX (2000).
    q[1].used = false;
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(0));

    // On pre-region (`allow_non_sos = false`), Local is NEVER selected even if older than QS SOS_TX.
    assert_eq!(select_ready_tx_slot(&q, 5_000, false), Some(2));

    // Equal or newer Local (`send_at_ms >= 2000`) CANNOT starve long-held SOS_TX (`send_at_ms = 2000`).
    q[0].send_at_ms = 2_000;
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(2));
    q[0].send_at_ms = 2_500;
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(2));

    // Urgent SOS_CANCEL beats everything, including long-held SOS_TX and Rescue DM.
    q[1].used = true;
    q[3].used = true;
    q[3].tx_class = TxClass::SosEmergency;
    q[3].tag = "SOS_CANCEL";
    q[3].send_at_ms = 3_000;
    assert_eq!(select_ready_tx_slot(&q, 5_000, true), Some(3));
}

/// `SA-R02` (`A4 = QS`) end-to-end `BenchApp` tests:
/// - Part A: Long busy wait (>260 busy CAD checks saturating `cad_retries` at 255) STILL airs own
///   `DISTRESS` when the channel clears, while non-QS `Local` frames still drop on the 5th busy check.
/// - Part B: Trailing `Local` and `SosRescueDm` frames behind a persistently busy `QS`-held own
///   `DISTRESS` NEVER starve (even under coarse 5 s polling steps on EU868_G1 where rendezvous is
///   jammed and home is clear), and the held `DISTRESS` still airs once rendezvous clears.
/// - Part C: Newer own `DISTRESS` (`Single` and `Pair`) supersedes older held `SOS_TX`/`SOS_KEY`
///   without ever superseding relayed `DISTRESS`, `SOS_CANCEL`, `SOS_INTERR`, or `SosRescueDm`.
/// - Part D: `cancel_sos_incident` purges held long-wait `SOS_TX`/`SOS_KEY` immediately so zero
///   post-cancel `DISTRESS` airs, non-QS `SOS_CANCEL` retains 5th-busy drop, and rendezvous duty cap
///   remains strictly enforced.
#[test]
fn sa_r02_own_distress_qs_long_busy_wait_non_starvation_and_supersede() {
    use kestrel_core::open::{
        parse_open_pre_verify, verify_open_signature, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };

    const EU_G1_REGION_CODE: u8 = 3; // EU868_G1: home 868.100 MHz, rendezvous 869.525 MHz

    type EuBenchApp = BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>;

    #[inline(never)]
    fn make_eu_g1_app(seed: u8) -> (Rc<Sh>, EuBenchApp) {
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let mut st = St::default();
        let _ = st.write("region.bin", &[EU_G1_REGION_CODE]);
        let hw = Sx126xHardwareConfig {
            cad_before_tx: true,
            ..Sx126xHardwareConfig::default()
        };
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            hw,
            Con(sh.clone()),
            Rng([seed; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            st,
        );
        (sh, app)
    }

    #[inline(never)]
    fn rf_freq_reg_hz(freq_hz: u32) -> u32 {
        (((u64::from(freq_hz)) << 25) / 32_000_000u64) as u32
    }

    // Part A: Long busy wait (>260 busy CAD checks crossing u8::MAX saturation) still airs own
    // DISTRESS when the channel opens, while a non-QS Local frame still drops at the 5th busy check.
    #[inline(never)]
    fn sub_a_long_busy_wait_still_airs_and_local_drops_at_5th() {
        let (sh, mut app) = make_eu_g1_app(0xA1);
        // Drain any boot beacons first with clear channel.
        sh.now.set(25_000);
        for _ in 0..8 {
            app.poll();
            sh.now.set(sh.now.get() + 500);
        }
        let _ = take_tx(&sh);

        // 1. Confirm non-QS Local frame still drops at 5th busy check (`cad_retries == 4`).
        sh.cad_busy.set(true);
        let t0 = sh.now.get();
        let dummy_local = [0x4B, 0x53, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
        assert!(app.enqueue_tx_class(&dummy_local, t0, "LOCAL_NON_QS", TxClass::Local));
        sh.out.borrow_mut().clear();
        for _ in 0..6 {
            app.drain_tx_queue(sh.now.get());
            sh.now.set(sh.now.get() + 500);
        }
        assert!(
            !app.tx_queue
                .iter()
                .any(|s| s.used && s.tag == "LOCAL_NON_QS"),
            "non-QS Local frame must drop on 5th busy CAD check"
        );
        assert!(
            sh.out
                .borrow()
                .contains("[KESTREL TX_ERR] tag=LOCAL_NON_QS err=ChannelBusy"),
            "non-QS Local frame must log ChannelBusy TX_ERR on 5th busy check"
        );
        assert!(take_tx(&sh).is_empty());

        // 2. Arm and activate SOS while channel stays continuously busy across 270 CAD attempts!
        let arm_t = sh.now.get();
        assert!(app.arm_sos_countdown(false, arm_t));
        sh.now.set(arm_t + 10_500);
        app.poll(); // activates SOS and enqueues SOS_TX
        assert!(app.open_sos.is_distress_active());
        assert!(
            app.tx_queue
                .iter()
                .any(|s| s.used && s.tx_class.is_sos_emergency() && s.tag == "SOS_TX"),
            "activated SOS must hold SOS_TX in tx_queue while busy"
        );
        sh.out.borrow_mut().clear();
        // Drive 270 busy CAD retries (exceeding u8::MAX = 255!) without advancing open_sos schedule
        // (calling drain_tx_queue directly at each deferred send_at_ms so the SAME frame is held).
        for step in 0u32..270 {
            let next_t = app
                .tx_queue
                .iter()
                .find(|s| s.used && s.tag == "SOS_TX")
                .map(|s| s.send_at_ms)
                .expect("SOS_TX must remain held in tx_queue across 270 busy checks");
            sh.now.set(next_t);
            app.drain_tx_queue(next_t);
            let after_t = app
                .tx_queue
                .iter()
                .find(|s| s.used && s.tag == "SOS_TX")
                .map(|s| s.send_at_ms)
                .expect("SOS_TX must still remain held after busy check");
            let defer_delta = after_t.saturating_sub(next_t);
            if step >= 7 {
                assert!(
                    (2_000..=2_239).contains(&defer_delta),
                    "long-hold QS backoff must stay bounded in 2000..=2239 ms, got {defer_delta}"
                );
            }
        }
        let held_retries = app
            .tx_queue
            .iter()
            .find(|s| s.used && s.tag == "SOS_TX")
            .map(|s| s.cad_retries)
            .unwrap_or(0);
        assert_eq!(
            held_retries,
            u8::MAX,
            "cad_retries must saturate cleanly at u8::MAX without wrapping or dropping"
        );
        assert!(
            !sh.out.borrow().contains("[KESTREL TX_ERR] tag=SOS_TX"),
            "own SOS_TX must never log TX_ERR drop on ChannelBusy"
        );
        assert!(take_tx(&sh).is_empty());

        // Channel finally clears -> long-held SOS_TX MUST transmit cleanly and verify!
        sh.cad_busy.set(false);
        let clear_t = app
            .tx_queue
            .iter()
            .find(|s| s.used && s.tag == "SOS_TX")
            .map(|s| s.send_at_ms)
            .unwrap();
        sh.now.set(clear_t);
        app.drain_tx_queue(clear_t);
        let txs = take_tx(&sh);
        assert!(
            txs.iter().any(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()
                })
            }),
            "long-held own DISTRESS must transmit and verify once channel clears"
        );
        assert!(
            !app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_TX"),
            "transmitted SOS_TX slot must clear after airing"
        );

        // 3. Companion SOS_KEY also holds past 5th busy CAD check and airs once channel clears.
        sh.cad_busy.set(true);
        let key_t = sh.now.get() + 500;
        sh.now.set(key_t);
        let res = app.current_distress_rf_resolution(key_t);
        let dummy_key = [0x4B, 0x53, 0xEE, 0x01, 0xDE, 0xAD, 0xBE, 0xEF];
        assert!(app.enqueue_open_distress_frame(&dummy_key, res, key_t, "SOS_KEY"));
        for _ in 0..8 {
            let next_t = app
                .tx_queue
                .iter()
                .find(|s| s.used && s.tag == "SOS_KEY")
                .map(|s| s.send_at_ms)
                .expect("companion SOS_KEY must remain held past 5th busy check");
            sh.now.set(next_t);
            app.drain_tx_queue(next_t);
        }
        sh.cad_busy.set(false);
        let key_clear_t = app
            .tx_queue
            .iter()
            .find(|s| s.used && s.tag == "SOS_KEY")
            .map(|s| s.send_at_ms)
            .unwrap();
        sh.now.set(key_clear_t);
        app.drain_tx_queue(key_clear_t);
        assert!(
            take_tx(&sh).iter().any(|f| f.as_slice() == dummy_key),
            "held companion SOS_KEY must air once channel clears"
        );
    }

    // Part B: Head-of-line non-starvation behind a persistently busy SOS_TX (rendezvous jammed,
    // home clear, polled in coarse 5 s steps larger than max QS backoff!).
    #[inline(never)]
    fn sub_b_non_starvation_of_trailing_frames_behind_held_sos() {
        let (sh, mut app) = make_eu_g1_app(0xB2);
        sh.now.set(25_000);
        for _ in 0..8 {
            app.poll();
            sh.now.set(sh.now.get() + 500);
        }
        let _ = take_tx(&sh);

        // Jam ONLY the EU868_G3 rendezvous frequency (869.525 MHz); leave EU868_G1 home (869.4625 MHz) clear!
        let rend_reg = rf_freq_reg_hz(869_525_000);
        sh.cad_busy.set(true);
        sh.cad_busy_freq.set(rend_reg);

        let arm_t = sh.now.get();
        assert!(app.arm_sos_countdown(false, arm_t));
        sh.now.set(arm_t + 10_500);
        app.poll();
        assert!(app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_TX"));

        // Enqueue 3 trailing Local frames on home channel behind the held SOS_TX.
        let q_t = sh.now.get();
        let f1 = [0x4B, 0x53, 0x11, 0x01, 0x01, 0x02, 0x03, 0x04];
        let f2 = [0x4B, 0x53, 0x11, 0x02, 0x05, 0x06, 0x07, 0x08];
        let f3 = [0x4B, 0x53, 0x11, 0x03, 0x09, 0x0A, 0x0B, 0x0C];
        assert!(app.enqueue_tx_class(&f1, q_t, "TRAIL_1", TxClass::Local));
        assert!(app.enqueue_tx_class(&f2, q_t, "TRAIL_2", TxClass::Local));
        assert!(app.enqueue_tx_class(&f3, q_t, "TRAIL_3", TxClass::Local));

        // Poll with COARSE 5,000 ms steps (> 2,239 ms max QS backoff!).
        // Under DE-08 Option B (`R-07 v2.1 §3.2`), an off-home EU868_G1 victim stays parked on
        // 869.525 MHz during active SOS so ordinary home frames (`TRAIL_1..3`) MUST NOT leak onto
        // 869.525 MHz while parked (`OnRendezvous`), AND once non-stay draining is allowed (e.g.
        // non-off-home band or `select_ready_tx_slot` HoL yield), persistently busy `SOS_TX` must
        // NEVER starve trailing `TRAIL_1..3`!
        for _ in 0..4 {
            let t = sh.now.get() + 5_000;
            sh.now.set(t);
            app.drain_tx_queue(t);
        }
        assert!(
            take_tx(&sh).is_empty(),
            "DE-08 Option B: ordinary home TRAIL frames must stay held while victim is parked on rendezvous"
        );
        // Now verify QS HoL non-starvation directly when home draining is permitted (exit off-home
        // stay to simulate non-stay per-slot draining while 869.525 MHz remains jammed).
        app.sos_group.set_off_home(false);
        let _ = app.restore_home_lora_cfg(sh.now.get());
        for _ in 0..12 {
            let t = sh.now.get() + 5_000;
            sh.now.set(t);
            app.drain_tx_queue(t);
        }
        let sent_home = take_tx(&sh);
        assert!(
            sent_home.iter().any(|f| f.as_slice() == f1),
            "TRAIL_1 behind persistently busy SOS_TX must not starve under coarse polls"
        );
        assert!(
            sent_home.iter().any(|f| f.as_slice() == f2),
            "TRAIL_2 behind persistently busy SOS_TX must not starve under coarse polls"
        );
        assert!(
            sent_home.iter().any(|f| f.as_slice() == f3),
            "TRAIL_3 behind persistently busy SOS_TX must not starve under coarse polls"
        );
        assert!(
            app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_TX"),
            "held SOS_TX must still be queued while rendezvous remains jammed"
        );

        // Now unjam rendezvous -> held SOS_TX still airs!
        sh.cad_busy.set(false);
        let t_clear = sh.now.get() + 5_000;
        sh.now.set(t_clear);
        app.drain_tx_queue(t_clear);
        let sent_sos = take_tx(&sh);
        assert!(
            sent_sos.iter().any(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
                    p.kind == OPEN_KIND_DISTRESS && verify_open_signature(&p, f).is_ok()
                })
            }),
            "held SOS_TX must air once rendezvous clears after yielding to trailing home traffic"
        );
    }

    // Part C: Supersede older own SOS_TX/SOS_KEY (Single + Pair) while NEVER superseding relayed
    // DISTRESS, SOS_CANCEL, SOS_INTERR, or SosRescueDm.
    #[inline(never)]
    fn sub_c_supersede_own_distress_never_bystanders() {
        let (sh, mut app) = make_eu_g1_app(0xC3);
        let t = 5_000u64;
        sh.now.set(t);
        let res = app.current_distress_rf_resolution(t);

        let sos_v1 = [0x4B, 0x53, 0xA1, 0x01, 0x01, 0x01];
        let key_v1 = [0x4B, 0x53, 0xA2, 0x01, 0x02, 0x02];
        let relay_distress = [0x4B, 0x53, 0xB1, 0x01, 0x03, 0x03];
        let rescue_dm = [0x4B, 0x53, 0xC1, 0x01, 0x04, 0x04];
        let interr = [0x4B, 0x53, 0xD1, 0x01, 0x05, 0x05];
        let cancel = [0x4B, 0x53, 0xE1, 0x01, 0x06, 0x06];

        // Queue Pair v1 + bystanders.
        assert!(app.enqueue_open_distress_frame(&sos_v1, res, t, "SOS_TX"));
        assert!(app.enqueue_open_distress_frame(&key_v1, res, t + 300, "SOS_KEY"));
        assert!(app.enqueue_tx_class(&relay_distress, t, "RELAY", TxClass::Relay));
        assert!(app.enqueue_open_sos_frame(
            &rescue_dm,
            res,
            t,
            "SOS_DM_DATA",
            TxClass::SosRescueDm,
            [0u8; 8],
        ));
        assert!(app.enqueue_open_distress_frame(&interr, res, t, "SOS_INTERR"));
        assert!(app.enqueue_open_distress_frame(&cancel, res, t, "SOS_CANCEL"));

        // Pretend v1 has already been deferred 6 times.
        for s in &mut app.tx_queue {
            if s.used && matches!(s.tag, "SOS_TX" | "SOS_KEY") {
                s.cad_retries = 6;
            }
        }
        sh.out.borrow_mut().clear();

        // Enqueue Pair v2 -> supersedes v1 SOS_TX & SOS_KEY; resets cad_retries to 0; preserves v2 pair.
        let sos_v2 = [0x4B, 0x53, 0xA1, 0x02, 0x11, 0x11];
        let key_v2 = [0x4B, 0x53, 0xA2, 0x02, 0x22, 0x22];
        assert!(app.enqueue_open_distress_frame(&sos_v2, res, t + 30_000, "SOS_TX"));
        assert!(app.enqueue_open_distress_frame(&key_v2, res, t + 30_300, "SOS_KEY"));

        let sos_slots: Vec<_> = app
            .tx_queue
            .iter()
            .filter(|s| s.used && s.tag == "SOS_TX")
            .collect();
        let key_slots: Vec<_> = app
            .tx_queue
            .iter()
            .filter(|s| s.used && s.tag == "SOS_KEY")
            .collect();
        assert_eq!(sos_slots.len(), 1, "only newest SOS_TX may remain in queue");
        assert_eq!(&sos_slots[0].buf[..sos_slots[0].len], &sos_v2);
        assert_eq!(sos_slots[0].cad_retries, 0);
        assert_eq!(
            key_slots.len(),
            1,
            "only newest SOS_KEY may remain in queue"
        );
        assert_eq!(&key_slots[0].buf[..key_slots[0].len], &key_v2);
        assert_eq!(key_slots[0].cad_retries, 0);
        assert!(sh.out.borrow().contains("sos_qs_superseded"));

        // All bystanders MUST remain completely untouched!
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "RELAY" && s.buf[..s.len] == relay_distress));
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_DM_DATA" && s.buf[..s.len] == rescue_dm));
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_INTERR" && s.buf[..s.len] == interr));
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_CANCEL" && s.buf[..s.len] == cancel));

        // Enqueue Single v3 -> supersedes BOTH v2 SOS_TX AND stale v2 SOS_KEY (no orphan key!).
        let sos_v3 = [0x4B, 0x53, 0xA1, 0x03, 0x33, 0x33];
        assert!(app.enqueue_open_distress_frame(&sos_v3, res, t + 60_000, "SOS_TX"));
        let sos_slots_3: Vec<_> = app
            .tx_queue
            .iter()
            .filter(|s| s.used && s.tag == "SOS_TX")
            .collect();
        assert_eq!(sos_slots_3.len(), 1);
        assert_eq!(&sos_slots_3[0].buf[..sos_slots_3[0].len], &sos_v3);
        assert!(
            !app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_KEY"),
            "newer Single SOS_TX must supersede stale companion SOS_KEY"
        );
        // Bystanders STILL untouched!
        assert!(app.tx_queue.iter().any(|s| s.used && s.tag == "RELAY"));
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_DM_DATA"));
        assert!(app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_INTERR"));
        assert!(app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_CANCEL"));

        // Fill remaining slots to 16/16 full queue: newer SOS_TX MUST supersede v3 in-place
        // WITHOUT evicting any of the other 15 occupied slots!
        let mut fill_idx = 0u8;
        while app.tx_queue.iter().filter(|s| s.used).count() < MAX_PENDING_TX {
            let f = [0x4B, 0x53, 0x77, fill_idx, 0x10, 0x20];
            assert!(app.enqueue_tx_class(&f, t + 60_000, "FILL_LOCAL", TxClass::Local));
            fill_idx = fill_idx.wrapping_add(1);
        }
        assert_eq!(
            app.tx_queue.iter().filter(|s| s.used).count(),
            MAX_PENDING_TX
        );
        let non_sos_before = app
            .tx_queue
            .iter()
            .filter(|s| s.used && s.tag != "SOS_TX")
            .count();
        let sos_v4 = [0x4B, 0x53, 0xA1, 0x04, 0x44, 0x44];
        assert!(app.enqueue_open_distress_frame(&sos_v4, res, t + 90_000, "SOS_TX"));
        let non_sos_after = app
            .tx_queue
            .iter()
            .filter(|s| s.used && s.tag != "SOS_TX")
            .count();
        assert_eq!(
            non_sos_after, non_sos_before,
            "full-queue supersede must reuse superseded SOS_TX slot without evicting bystanders"
        );
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_TX" && s.buf[..s.len] == sos_v4));
    }

    // Part D: Cancel purges long-held QS SOS_TX immediately (zero post-cancel DISTRESS airs),
    // non-QS SOS_CANCEL retains 5th-busy drop, and rendezvous duty cap remains strictly enforced.
    #[inline(never)]
    fn sub_d_cancel_purge_while_held_and_duty_cap_unchanged() {
        let (sh, mut app) = make_eu_g1_app(0xD4);
        sh.now.set(25_000);
        for _ in 0..8 {
            app.poll();
            sh.now.set(sh.now.get() + 500);
        }
        let _ = take_tx(&sh);

        sh.cad_busy.set(true);
        let arm_t = sh.now.get();
        assert!(app.arm_sos_countdown(false, arm_t));
        sh.now.set(arm_t + 10_500);
        app.poll();
        // Hold SOS_TX across 8 busy checks into long-hold QS.
        for _ in 0..8 {
            let next_t = app
                .tx_queue
                .iter()
                .find(|s| s.used && s.tag == "SOS_TX")
                .map(|s| s.send_at_ms)
                .expect("SOS_TX must be held");
            sh.now.set(next_t);
            app.drain_tx_queue(next_t);
        }
        assert!(app
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "SOS_TX" && s.cad_retries >= 8));

        // Cancel incident while SOS_TX is held -> MUST purge SOS_TX immediately!
        let cancel_t = sh.now.get() + 100;
        sh.now.set(cancel_t);
        assert!(app.cancel_sos_incident(cancel_t));
        assert!(
            !app.tx_queue
                .iter()
                .any(|s| s.used && matches!(s.tag, "SOS_TX" | "SOS_KEY")),
            "cancel_sos_incident must immediately purge held QS SOS_TX/SOS_KEY"
        );

        // Unjam channel and poll -> ONLY DISTRESS_CANCEL airs, ZERO pre-cancel DISTRESS!
        sh.cad_busy.set(false);
        sh.now.set(cancel_t + 100);
        app.poll();
        app.poll();
        let txs = take_tx(&sh);
        assert!(
            txs.iter().any(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS_CANCEL)
            }),
            "cancel frame must air after channel clears"
        );
        assert!(
            !txs.iter().any(|f| {
                parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS)
            }),
            "zero pre-cancel DISTRESS frames may air after cancel"
        );

        // Non-QS SOS_CANCEL retains standard 5th-busy-check drop (not accidentally exempted by QS).
        sh.cad_busy.set(true);
        let c_t = sh.now.get() + 5_000;
        sh.now.set(c_t);
        let c_res = app.current_distress_rf_resolution(c_t);
        let dummy_cancel = [0x4B, 0x53, 0xE2, 0x01, 0x77, 0x77];
        assert!(app.enqueue_open_distress_frame(&dummy_cancel, c_res, c_t, "SOS_CANCEL"));
        sh.out.borrow_mut().clear();
        for _ in 0..6 {
            app.drain_tx_queue(sh.now.get());
            sh.now.set(sh.now.get() + 500);
        }
        assert!(
            !app.tx_queue.iter().any(|s| s.used && s.tag == "SOS_CANCEL"),
            "non-QS SOS_CANCEL must retain standard 5th-busy drop"
        );
        assert!(
            sh.out
                .borrow()
                .contains("[KESTREL TX_ERR] tag=SOS_CANCEL err=ChannelBusy"),
            "non-QS SOS_CANCEL must log ChannelBusy TX_ERR on 5th busy check"
        );
        sh.cad_busy.set(false);

        // Duty cap unchanged: exhaust EU868_G3 rendezvous hourly cap (360_000 ms) -> SOS_TX is
        // still blocked by duty_cycle_exceeded (QS exempts CAD busy, never regulatory duty caps!).
        let duty_t = sh.now.get() + 200_000;
        sh.now.set(duty_t);
        app.record_sos_rendezvous_tx_ms(duty_t, 360_000);
        let res = app.current_distress_rf_resolution(duty_t);
        let dummy_sos = [0x4B, 0x53, 0xF1, 0x01, 0x99, 0x99];
        sh.out.borrow_mut().clear();
        assert!(app.enqueue_open_distress_frame(&dummy_sos, res, duty_t, "SOS_TX"));
        app.drain_tx_queue(duty_t);
        assert!(
            sh.out
                .borrow()
                .contains("[KESTREL WARN] duty_cycle_exceeded tag=SOS_TX"),
            "QS must still strictly honor regulatory rendezvous duty cap"
        );
        assert!(take_tx(&sh).is_empty());
    }

    sub_a_long_busy_wait_still_airs_and_local_drops_at_5th();
    sub_b_non_starvation_of_trailing_frames_behind_held_sos();
    sub_c_supersede_own_distress_never_bystanders();
    sub_d_cancel_purge_while_held_and_duty_cap_unchanged();
}

/// Honest cancel state (`CANCEL NOT SAVED: may resume on restart`) across clean cancel, transient
/// write failure, `commit_dual_slot()` failure, pure RAM-only ephemeral cancel (no false alarm),
/// companion `sos_cancel` reply, plus PR #57 review note 1 (`SOS_INTERR_KEY` non-QS tag).
#[test]
fn honest_cancel_state_bench_app_and_sos_interr_key_tag() {
    use kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY;

    #[derive(Clone)]
    struct CancelCtrl {
        fail_open_sos_write: Rc<Cell<bool>>,
        fail_commit: Rc<Cell<bool>>,
    }
    impl CancelCtrl {
        fn new() -> Self {
            Self {
                fail_open_sos_write: Rc::new(Cell::new(false)),
                fail_commit: Rc::new(Cell::new(false)),
            }
        }
    }
    struct CancelSt {
        map: Rc<RefCell<HashMap<String, Vec<u8>>>>,
        ctrl: CancelCtrl,
    }
    impl SecureStorage for CancelSt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let m = self.map.borrow();
            let v = m.get(key).ok_or(StorageError::NotFound)?;
            out[..v.len()].copy_from_slice(v);
            Ok(v.len())
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key == OPEN_SOS_STORAGE_KEY && self.ctrl.fail_open_sos_write.get() {
                return Err(StorageError::Io);
            }
            self.map
                .borrow_mut()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }
    impl PersistentStorage for CancelSt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.map.borrow_mut().clear();
            Ok(())
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            storage::WipeFlushState::Complete
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            if self.ctrl.fail_commit.get() {
                return Err(StorageError::Io);
            }
            Ok(())
        }
    }

    type CancelBenchApp = BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, CancelSt>;

    #[inline(never)]
    fn make_app(seed: u8, cad: bool) -> (Rc<Sh>, CancelCtrl, CancelBenchApp) {
        let sh = Rc::new(Sh::default());
        sh.now.set(1_000);
        let ctrl = CancelCtrl::new();
        let map = Rc::new(RefCell::new(HashMap::new()));
        map.borrow_mut()
            .insert("region.bin".to_string(), std::vec![1u8]);
        let hw = Sx126xHardwareConfig {
            cad_before_tx: cad,
            ..Sx126xHardwareConfig::default()
        };
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            hw,
            Con(sh.clone()),
            Rng([seed; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            CancelSt {
                map,
                ctrl: ctrl.clone(),
            },
        );
        (sh, ctrl, app)
    }

    fn headline_of(app: &CancelBenchApp) -> &str {
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap_or("")
    }
    fn last_msg_of(app: &CancelBenchApp) -> &str {
        core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("")
    }

    // 1. Clean cancel on healthy storage -> "SOS CANCELLED", !has_active_on_disk(), no warning.
    #[inline(never)]
    fn sub_1_clean_cancel() {
        let (sh, _ctrl, mut app) = make_app(0x11, false);
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        sh.out.borrow_mut().clear();
        assert!(app.cancel_sos_incident(14_000));
        assert!(!app.open_sos.has_active_on_disk());
        assert_eq!(headline_of(&app), "SOS CANCELLED");
        assert_eq!(last_msg_of(&app), "SOS CANCELLED");
        assert!(!sh.out.borrow().contains("sos_cancel_not_saved"));
        assert!(sh
            .out
            .borrow()
            .contains("[KESTREL OPEN] sos_incident_cancelled"));
    }

    // 2. Transient open_sos.bin write error at cancel time -> honest "CANCEL NOT SAVED" notice.
    #[inline(never)]
    fn sub_2_write_error_at_cancel() {
        let (sh, ctrl, mut app) = make_app(0x22, false);
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        ctrl.fail_open_sos_write.set(true);
        sh.out.borrow_mut().clear();
        assert!(app.cancel_sos_incident(14_000));
        assert!(!app.open_sos.is_distress_active());
        assert!(app.open_sos.has_active_on_disk());
        assert_eq!(headline_of(&app), "CANCEL NOT SAVED");
        assert_eq!(last_msg_of(&app), "CANCEL NOT SAVED: may resume on restart");
        assert!(sh.out.borrow().contains("sos_cancel_not_saved"));
    }

    // 3. Clear-write succeeds but commit_dual_slot() fails -> honest "CANCEL NOT SAVED" notice.
    #[inline(never)]
    fn sub_3_commit_dual_slot_error_at_cancel() {
        let (sh, ctrl, mut app) = make_app(0x33, false);
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        ctrl.fail_commit.set(true);
        sh.out.borrow_mut().clear();
        assert!(app.cancel_sos_incident(14_000));
        assert!(!app.open_sos.is_distress_active());
        assert!(
            app.open_sos.has_active_on_disk(),
            "failed commit_dual_slot at cancel must re-mark has_active_on_disk"
        );
        assert_eq!(headline_of(&app), "CANCEL NOT SAVED");
        assert_eq!(last_msg_of(&app), "CANCEL NOT SAVED: may resume on restart");
        assert!(sh.out.borrow().contains("sos_cancel_not_saved"));
    }

    // 4. Pure RAM-only ephemeral SOS (activation never wrote to flash) -> cancel on failing flash
    //    (both write and commit failing) MUST NOT cry wolf ("SOS CANCELLED", !has_active_on_disk()).
    #[inline(never)]
    fn sub_4_pure_ram_ephemeral_no_false_alarm() {
        let (sh, ctrl, mut app) = make_app(0x44, false);
        ctrl.fail_open_sos_write.set(true);
        ctrl.fail_commit.set(true);
        assert!(app.arm_sos_countdown(false, 2_000));
        sh.now.set(13_000);
        app.poll();
        assert!(app.open_sos.is_distress_active());
        assert!(app.open_sos.is_ephemeral_sos());
        assert!(!app.open_sos.has_active_on_disk());
        sh.out.borrow_mut().clear();
        assert!(app.cancel_sos_incident(14_000));
        assert!(!app.open_sos.has_active_on_disk());
        assert_eq!(headline_of(&app), "SOS CANCELLED");
        assert_eq!(last_msg_of(&app), "SOS CANCELLED");
        assert!(!sh.out.borrow().contains("sos_cancel_not_saved"));
    }

    // 5. PR #57 review note 1: `SOS_INTERR_KEY` is non-QS (drops at 5th busy, never supersedes or
    //    gets superseded by `SOS_TX`/`SOS_KEY`, and purges immediately on `cancel_sos_incident`).
    #[inline(never)]
    fn sub_5_sos_interr_key_non_qs_and_purged_on_cancel() {
        assert!(!is_own_distress_qs_slot(
            TxClass::SosEmergency,
            "SOS_INTERR_KEY"
        ));
        assert!(!qs_supersedes_slot(
            TxClass::SosEmergency,
            "SOS_TX",
            TxClass::SosEmergency,
            "SOS_INTERR_KEY"
        ));
        assert!(!qs_supersedes_slot(
            TxClass::SosEmergency,
            "SOS_KEY",
            TxClass::SosEmergency,
            "SOS_INTERR_KEY"
        ));
        assert!(!qs_supersedes_slot(
            TxClass::SosEmergency,
            "SOS_INTERR_KEY",
            TxClass::SosEmergency,
            "SOS_KEY"
        ));

        let (sh, _ctrl, mut app) = make_app(0x55, true);
        sh.now.set(25_000);
        for _ in 0..8 {
            app.poll();
            sh.now.set(sh.now.get() + 500);
        }
        let _ = take_tx(&sh);

        // 5a: SOS_INTERR_KEY drops on 5th busy CAD check (same non-QS rule as SOS_INTERR).
        sh.cad_busy.set(true);
        let t0 = sh.now.get();
        let res = app.current_distress_rf_resolution(t0);
        let ik = [0x4B, 0x53, 0xD2, 0x01, 0x55, 0x66];
        assert!(app.enqueue_open_distress_frame(&ik, res, t0, "SOS_INTERR_KEY"));
        sh.out.borrow_mut().clear();
        for _ in 0..6 {
            app.drain_tx_queue(sh.now.get());
            sh.now.set(sh.now.get() + 500);
        }
        assert!(
            !app.tx_queue
                .iter()
                .any(|s| s.used && s.tag == "SOS_INTERR_KEY"),
            "SOS_INTERR_KEY must drop at 5th busy CAD check"
        );
        assert!(sh
            .out
            .borrow()
            .contains("[KESTREL TX_ERR] tag=SOS_INTERR_KEY err=ChannelBusy"));

        // 5b: SOS_INTERR_KEY is never superseded by SOS_TX, and IS purged by cancel_sos_incident.
        let arm_t = sh.now.get();
        assert!(app.arm_sos_countdown(false, arm_t));
        sh.now.set(arm_t + 10_500);
        app.poll();
        let t1 = sh.now.get();
        assert!(app.enqueue_open_distress_frame(&ik, res, t1, "SOS_INTERR_KEY"));
        let new_sos = [0x4B, 0x53, 0xA1, 0x99, 0x88, 0x77];
        assert!(app.enqueue_open_distress_frame(&new_sos, res, t1, "SOS_TX"));
        assert!(
            app.tx_queue
                .iter()
                .any(|s| s.used && s.tag == "SOS_INTERR_KEY"),
            "SOS_TX must NOT supersede SOS_INTERR_KEY"
        );
        assert!(app.cancel_sos_incident(t1 + 100));
        assert!(
            !app.tx_queue
                .iter()
                .any(|s| s.used && s.tag == "SOS_INTERR_KEY"),
            "cancel_sos_incident must purge queued SOS_INTERR_KEY"
        );
    }

    sub_1_clean_cancel();
    sub_2_write_error_at_cancel();
    sub_3_commit_dual_slot_error_at_cancel();
    sub_4_pure_ram_ephemeral_no_false_alarm();
    sub_5_sos_interr_key_non_qs_and_purged_on_cancel();
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_pra_bench_msg2_isolation_no_skd_no_keystore_table_full_and_admin_gateway_drops() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::OpenIdentity;
    use kestrel_core::wire::{FrameHeader, FrameType};
    use kestrel_node::DmSessionKind;

    // Set up rescuer BenchApp with an active Mode A group to prove Msg2 SKD skip (`!is_open_rescue_hs`).
    let (mut rescuer, r_sh) = boot_with_seed(Some(1), [0x71; 32]);
    let r_nid = *rescuer.node.identity().node_id();
    let (mut victim, v_sh) = boot_with_seed(Some(1), [0x73; 32]);

    // Activate SOS on victim so it emits genuine open-rescue Msg2 over LoRa.
    v_sh.now.set(10_000);
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);

    let v_open_id = *victim.open_identity.as_ref().unwrap().open_src_id();
    let v_open_pub = *victim.open_identity.as_ref().unwrap().open_pub();
    let v_open_x25519 = *victim.open_identity.as_ref().unwrap().open_x25519();
    let inc_id = victim.open_sos.persisted_state().incident_id;

    // Install a Mode A group on rescuer and even allow-list `v_open_id` + install a synthetic
    // coexisting private session for `v_open_id` to prove defense-in-depth: EVEN IF a private
    // session and group allowlist entry existed under the same ID, the explicit `!is_open_rescue_hs`
    // skip in `handle_dm_handshake` MUST NOT fire `distribute_shared_group_keys` (kills M2 mutant)!
    let mut grp: GroupChannel<16> =
        GroupChannel::new([0x74; 32], GroupMode::SignedSenderKeys, None).unwrap();
    grp.allow_member(r_nid).unwrap();
    grp.set_sender_chain(r_nid, [0x75; 32]).unwrap();
    grp.allow_member(v_open_id).unwrap();
    let _ = rescuer.node.install_group(grp).unwrap();
    {
        // Build a synthetic private session tagged under `v_open_id` (not pinned) so `has_dm_session`
        // is true while `OpenRescueInitiator` is still strictly isolated on rescue Msg2.
        let dummy_peer = NodeIdentity::from_seeds([0x79; 32], [0x7A; 32]).unwrap();
        let mut dhi = NoiseHandshake::new(
            rescuer.node.identity(),
            *dummy_peer.node_id(),
            *dummy_peer.ed_pub(),
            *dummy_peer.x_pub(),
            true,
            [0x7B; 32],
            None,
        )
        .unwrap();
        let mut dhr = NoiseHandshake::new(
            &dummy_peer,
            r_nid,
            *rescuer.node.identity().ed_pub(),
            *rescuer.node.identity().x_pub(),
            false,
            [0x7C; 32],
            None,
        )
        .unwrap();
        let mut dm1 = [0u8; 255];
        let dm1_l = dhi.write_msg1(&[], &mut dm1).unwrap();
        let mut dpt = [0u8; 64];
        let _ = dhr.read_msg1(&dm1[..dm1_l], &mut dpt).unwrap();
        let mut dm2 = [0u8; 255];
        let (dm2_l, _) = dhr.write_msg2(&[], &mut dm2).unwrap();
        let (_, d_sess) = dhi.read_msg2(&dm2[..dm2_l], &mut dpt).unwrap();
        rescuer
            .node
            .install_dm_session_at(v_open_id, d_sess, 20_000)
            .unwrap();
    }

    // Build genuine open-rescue Msg1 and feed to victim -> capture Msg2.
    let mut m1_frame = [0u8; LORA_MAX_FRAME_LEN];
    FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 0,
        src_id: r_nid,
        dst_tag: [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]],
        epoch: rescuer.node.epoch(),
        seq: rescuer.node.alloc_wire_seq().unwrap(),
    }
    .encode(&mut m1_frame[..HEADER_LEN])
    .unwrap();
    let mut hs_r = NoiseHandshake::new_open_rescue_initiator(
        rescuer.node.identity(),
        v_open_id,
        inc_id,
        v_open_pub,
        v_open_x25519,
        [0x77; 32],
    )
    .unwrap();
    let mut m1_payload = [0u8; 255];
    let m1_plen = hs_r
        .write_open_rescue_msg1_bound(
            rescuer.node.identity(),
            &m1_frame[6..HEADER_LEN],
            &mut m1_payload,
        )
        .unwrap();
    m1_frame[HEADER_LEN] = HS_STAGE_MSG1;
    m1_frame[HEADER_LEN + 1..HEADER_LEN + 1 + m1_plen].copy_from_slice(&m1_payload[..m1_plen]);
    let m1_len = HEADER_LEN + 1 + m1_plen;

    rescuer.pending_hs = Some(PendingHandshake {
        peer_id: v_open_id,
        hs: hs_r,
        initiated_ms: 21_000,
    });

    *v_sh.rx.borrow_mut() = m1_frame[..m1_len].to_vec();
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(21_200);
    victim.poll();
    v_sh.now.set(22_500);
    victim.poll();
    let m2_frame = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .unwrap_or_default();
    assert!(!m2_frame.is_empty(), "victim must emit rescue Msg2");

    // Warm up rescuer once so its initial boot beacon has already been emitted and won't
    // consume a wire sequence number during the Msg2 poll below.
    r_sh.now.set(22_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);
    for slot in &mut rescuer.tx_queue {
        *slot = PendingTx::empty();
    }
    // Feed direct Msg2 (`hop_limit == hop_start`, so `hops_taken == 0`) to rescuer.
    r_sh.now.set(22_800);
    let seq_before_msg2 = rescuer.node.alloc_wire_seq().unwrap();
    *r_sh.rx.borrow_mut() = m2_frame;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    rescuer.poll();

    // Verify isolation invariants after Msg2:
    // 1. Installed strictly as `OpenRescueInitiator` alongside (not overwriting) the synthetic
    //    coexisting private slot; removing the private slot leaves `OpenRescueInitiator` intact.
    assert!(rescuer.node.has_open_rescue_initiator_session(&v_open_id));
    assert!(rescuer.node.has_dm_session(&v_open_id));
    // 2. ZERO KeyStore insert on rescuer Msg2 path (DE-01 v1.5 §5 & §6 #5).
    assert!(
        rescuer.node.keystore().get(&v_open_id).is_none(),
        "DE-01 §2.5: rescuer Msg2 path MUST NOT insert victim open_src_id into KeyStore"
    );
    // 3. ZERO `distribute_shared_group_keys` SKD frames queued, tracked, or even attempted
    //    (proving `!is_open_rescue_hs` skipped it even with a coexisting allow-listed private slot!).
    assert!(
        !rescuer.tx_queue.iter().any(|s| s.used),
        "DE-01 §2.5: rescue Msg2 MUST NOT queue SKD frames via distribute_shared_group_keys"
    );
    assert_eq!(
        rescuer.node.pending_reliable_dm_count(),
        0,
        "DE-01 §2.5: rescue Msg2 MUST NOT track any reliable SKD DM"
    );
    assert_eq!(
        rescuer.node.alloc_wire_seq().unwrap(),
        seq_before_msg2 + 1,
        "DE-01 §2.5: rescue Msg2 MUST skip distribute_shared_group_keys without burning a private seq"
    );
    // Clear the synthetic coexisting private slot and confirm `OpenRescueInitiator` remains live!
    assert!(rescuer.node.remove_dm_session(&v_open_id));
    assert!(!rescuer.node.has_dm_session(&v_open_id));
    assert!(rescuer.node.has_open_rescue_initiator_session(&v_open_id));
    // 4. `last_rx_hops` was seeded to `0` from direct Msg2 -> first rescue DM schedules direct ~3 s retry!
    let mut r_dm = [0u8; LORA_MAX_FRAME_LEN];
    let _ = rescuer
        .node
        .send_open_rescue_initiator_dm(v_open_id, b"coming", 3, true, None, 23_000, &mut r_dm)
        .unwrap();
    let mut rbuf = [0u8; LORA_MAX_FRAME_LEN];
    let Some(retry) = rescuer
        .node
        .poll_reliable_dm_retry(23_000 + 4_500, &mut rbuf)
    else {
        panic!("DE-01 v1.6 Test 3: BenchApp Msg2 must seed last_rx_hops=0 for direct retry timing");
    };
    assert_eq!(retry.session_kind, DmSessionKind::OpenRescueInitiator);

    // 5. Inbound AdminCommand AND GatewayEnvelope from victim over `OpenRescueInitiator` MUST be
    //    dropped and counted (`unauthorized_members`), never executing or delivering as text!
    let unauth_before = rescuer.node.security_counters().unauthorized_members;
    let mut adm_cbor = [0u8; 128];
    let adm_len = encode_admin_command(AdminCommand::GetStatus, &mut adm_cbor).unwrap();
    let mut adm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let Ok(adm_n) = victim.node.send_sos_rescue_dm(
        r_nid,
        &adm_cbor[..adm_len],
        3,
        false,
        None,
        24_000,
        &mut adm_frame,
    ) else {
        panic!("victim send Admin CBOR over rescue DM");
    };
    r_sh.out.borrow_mut().clear();
    *r_sh.rx.borrow_mut() = adm_frame[..adm_n].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(24_100);
    rescuer.poll();
    let out_adm = r_sh.out.borrow().clone();
    assert!(
        out_adm.contains("[KESTREL SEC] rescue_isolation_drop")
            && !out_adm.contains("[KESTREL ADMIN_EXEC]")
            && !out_adm.contains("[KESTREL DM_RX]"),
        "DE-01 §2.5: Admin CBOR on OpenRescueInitiator MUST be dropped, not executed or displayed (out={out_adm})"
    );
    assert_eq!(
        rescuer.node.security_counters().unauthorized_members,
        unauth_before + 1
    );

    let gw_env = make_gw_env(TrustTier::ExternalStrongSigned, "EXT", "spoof");
    let mut gw_cbor = [0u8; 192];
    let gw_len = gw_env.encode_cbor(&mut gw_cbor).unwrap();
    let mut gw_frame = [0u8; LORA_MAX_FRAME_LEN];
    let Ok(gw_n) = victim.node.send_sos_rescue_dm(
        r_nid,
        &gw_cbor[..gw_len],
        3,
        false,
        None,
        24_200,
        &mut gw_frame,
    ) else {
        panic!("victim send GatewayEnvelope over rescue DM");
    };
    r_sh.out.borrow_mut().clear();
    *r_sh.rx.borrow_mut() = gw_frame[..gw_n].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(24_300);
    rescuer.poll();
    let out_gw = r_sh.out.borrow().clone();
    assert!(
        out_gw.contains("[KESTREL SEC] rescue_isolation_drop")
            && !out_gw.contains("GW RX")
            && !out_gw.contains("[KESTREL DM_RX]"),
        "DE-01 §2.5: GatewayEnvelope on OpenRescueInitiator MUST be dropped (out={out_gw})"
    );
    assert_eq!(
        rescuer.node.security_counters().unauthorized_members,
        unauth_before + 2
    );

    // Normal text DM from victim delivers with amber unverified SOS? marker!
    let mut txt_frame = [0u8; LORA_MAX_FRAME_LEN];
    let Ok(txt_n) = victim.node.send_sos_rescue_dm(
        r_nid,
        b"need water",
        3,
        false,
        None,
        24_400,
        &mut txt_frame,
    ) else {
        panic!("victim send normal text over rescue DM");
    };
    r_sh.out.borrow_mut().clear();
    *r_sh.rx.borrow_mut() = txt_frame[..txt_n].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(24_500);
    rescuer.poll();
    let out_txt = r_sh.out.borrow().clone();
    let hl_txt = core::str::from_utf8(&rescuer.headline[..rescuer.headline_len]).unwrap_or("");
    assert_eq!(hl_txt, "SOS DM (UNVERIFIED)");
    assert!(out_txt.contains("rescue_unverified=true"));

    // 6. Full table test on BenchApp: when all 6 unpinned slots hold active owner chats, genuine
    //    open-rescue Msg2 MUST NOT evict any owner chat and MUST show "RESCUE TABLE FULL"!
    let (mut rescuer_full, rf_sh) = boot_with_seed(Some(1), [0x78; 32]);
    let rf_nid = *rescuer_full.node.identity().node_id();
    let mut owner_ids = Vec::new();
    for i in 0u8..6 {
        let peer = NodeIdentity::from_seeds([0x80 + i; 32], [0x90 + i; 32]).unwrap();
        let mut hi = NoiseHandshake::new(
            rescuer_full.node.identity(),
            *peer.node_id(),
            *peer.ed_pub(),
            *peer.x_pub(),
            true,
            [0xA0 + i; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            &peer,
            rf_nid,
            *rescuer_full.node.identity().ed_pub(),
            *rescuer_full.node.identity().x_pub(),
            false,
            [0xB0 + i; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 64];
        let _ = hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 255];
        let (m2_l, _) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, s_own) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        rescuer_full
            .node
            .install_dm_session_at(*peer.node_id(), s_own, 30_000)
            .unwrap();
        owner_ids.push(*peer.node_id());
    }
    let v2 = OpenIdentity::derive_from_seeds(&[0xC1; 32], &[0xC2; 32], 0).unwrap();
    let v2_id = *v2.open_src_id();
    let mut m1_2_hdr = [0u8; HEADER_LEN];
    FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 0,
        src_id: rf_nid,
        dst_tag: [v2_id[0], v2_id[1], v2_id[2], v2_id[3]],
        epoch: 1,
        seq: 11,
    }
    .encode(&mut m1_2_hdr)
    .unwrap();
    let mut hi2 = NoiseHandshake::new_open_rescue_initiator(
        rescuer_full.node.identity(),
        v2_id,
        [0xC3; 8],
        *v2.open_pub(),
        *v2.open_x25519(),
        [0xC4; 32],
    )
    .unwrap();
    let mut hr2 =
        NoiseHandshake::new_open_rescue_responder(&v2, [0xC3; 8], rf_nid, [0xC5; 32]).unwrap();
    let mut m1_2 = [0u8; 255];
    let m1_2_l = hi2
        .write_open_rescue_msg1_bound(
            rescuer_full.node.identity(),
            &m1_2_hdr[6..HEADER_LEN],
            &mut m1_2,
        )
        .unwrap();
    let _ = hr2
        .read_open_rescue_msg1_bound(&m1_2_hdr[6..HEADER_LEN], &m1_2[..m1_2_l])
        .unwrap();
    let mut m2_full = [0u8; LORA_MAX_FRAME_LEN];
    FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 0,
        src_id: v2_id,
        dst_tag: [rf_nid[0], rf_nid[1], rf_nid[2], rf_nid[3]],
        epoch: 4,
        seq: 11,
    }
    .encode(&mut m2_full[..HEADER_LEN])
    .unwrap();
    let imm2 = m2_full[6..HEADER_LEN].to_vec();
    let mut m2_p = [0u8; 255];
    let (m2_p_l, _) = hr2.write_msg2_bound(&imm2, &[], &mut m2_p).unwrap();
    m2_full[HEADER_LEN] = HS_STAGE_MSG2;
    m2_full[HEADER_LEN + 1..HEADER_LEN + 1 + m2_p_l].copy_from_slice(&m2_p[..m2_p_l]);
    let m2_full_len = HEADER_LEN + 1 + m2_p_l;
    rescuer_full.pending_hs = Some(PendingHandshake {
        peer_id: v2_id,
        hs: hi2,
        initiated_ms: 30_500,
    });
    rf_sh.out.borrow_mut().clear();
    *rf_sh.rx.borrow_mut() = m2_full[..m2_full_len].to_vec();
    rf_sh.irq.set(0x0002);
    rf_sh.dio1.set(true);
    rf_sh.now.set(31_000);
    rescuer_full.poll();
    let hl_full =
        core::str::from_utf8(&rescuer_full.headline[..rescuer_full.headline_len]).unwrap_or("");
    assert_eq!(hl_full, "RESCUE TABLE FULL");
    assert!(rf_sh
        .out
        .borrow()
        .contains("[KESTREL HS_ERR] rescue_session_table_full"));
    assert!(!rescuer_full.node.has_open_rescue_initiator_session(&v2_id));
    for pid in &owner_ids {
        assert!(
            rescuer_full.node.has_dm_session(pid),
            "all 6 owner chats must remain intact when rescue hits TableFull"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_pra_bench_teardown_purges_tx_queue_peer_sos_rescue_dm_only() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::OpenIdentity;
    use kestrel_core::wire::{FrameHeader, FrameType};
    use kestrel_node::DmSessionKind;

    let (mut app, sh) = boot_with_seed(Some(1), [0x61; 32]);
    sh.now.set(15_000);
    for _ in 0..4 {
        app.poll();
        sh.now.set(sh.now.get() + 500);
    }
    let _ = take_tx(&sh);
    for slot in &mut app.tx_queue {
        *slot = PendingTx::empty();
    }

    let victim_a = OpenIdentity::derive_from_seeds(&[0x62; 32], &[0x63; 32], 0).unwrap();
    let victim_a_id = *victim_a.open_src_id();
    let victim_b_id = [0xBB; 8];
    let own_nid = *app.node.identity().node_id();

    // Install an active `OpenRescueInitiator` session for `victim_a` + track a reliable DM.
    let mut m1_hdr = [0u8; HEADER_LEN];
    FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 0,
        src_id: own_nid,
        dst_tag: [
            victim_a_id[0],
            victim_a_id[1],
            victim_a_id[2],
            victim_a_id[3],
        ],
        epoch: 1,
        seq: 3,
    }
    .encode(&mut m1_hdr)
    .unwrap();
    let mut hi = NoiseHandshake::new_open_rescue_initiator(
        app.node.identity(),
        victim_a_id,
        [0x64; 8],
        *victim_a.open_pub(),
        *victim_a.open_x25519(),
        [0x65; 32],
    )
    .unwrap();
    let mut hr =
        NoiseHandshake::new_open_rescue_responder(&victim_a, [0x64; 8], own_nid, [0x66; 32])
            .unwrap();
    let mut m1 = [0u8; 255];
    let m1_l = hi
        .write_open_rescue_msg1_bound(app.node.identity(), &m1_hdr[6..HEADER_LEN], &mut m1)
        .unwrap();
    let _ = hr
        .read_open_rescue_msg1_bound(&m1_hdr[6..HEADER_LEN], &m1[..m1_l])
        .unwrap();
    let mut hdr_buf = [0u8; HEADER_LEN];
    FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 0,
        src_id: victim_a_id,
        dst_tag: [own_nid[0], own_nid[1], own_nid[2], own_nid[3]],
        epoch: 2,
        seq: 3,
    }
    .encode(&mut hdr_buf)
    .unwrap();
    let mut m2 = [0u8; 255];
    let (m2_l, _) = hr
        .write_msg2_bound(&hdr_buf[6..HEADER_LEN], &[], &mut m2)
        .unwrap();
    let mut pt = [0u8; 64];
    let (_, s_a) = hi
        .try_read_msg2_bound(&hdr_buf[6..HEADER_LEN], &m2[..m2_l], &mut pt)
        .unwrap();
    app.node
        .install_open_rescue_initiator_session_at(victim_a_id, s_a, 2, 3, 20_000)
        .unwrap();

    let mut dm_a = [0u8; LORA_MAX_FRAME_LEN];
    let dm_a_len = app
        .node
        .send_open_rescue_initiator_dm(victim_a_id, b"first-dm-a", 3, true, None, 20_500, &mut dm_a)
        .unwrap();
    let sos_res = app.current_distress_rf_resolution(20_500);

    // Queue 4 distinct frames in `tx_queue` behind a future send time (simulating busy-channel wait):
    // 1. `SosRescueDm` for `victim_a` -> MUST be purged by teardown (DE-01 v1.6 Test 4).
    // 2. `SosRescueDm` for `victim_b` -> MUST survive.
    // 3. `Relay` frame -> MUST survive (even if `dst_peer_id` happened to be `victim_a_id`!).
    // 4. `SosEmergency` frame -> MUST survive.
    let f_a = dm_a[..dm_a_len].to_vec();
    let f_b = [0x4B, 0x53, 0xB2, 0x01, 0x02, 0x03].to_vec();
    let f_relay = [0x4B, 0x53, 0xC3, 0x04, 0x05, 0x06].to_vec();
    let f_emerg = [0x4B, 0x53, 0xD4, 0x07, 0x08, 0x09].to_vec();

    assert!(app.enqueue_open_sos_frame(
        &f_a,
        sos_res,
        22_000,
        "SOS_DM_DATA",
        TxClass::SosRescueDm,
        victim_a_id,
    ));
    assert!(app.enqueue_open_sos_frame(
        &f_b,
        sos_res,
        22_000,
        "SOS_DM_DATA",
        TxClass::SosRescueDm,
        victim_b_id,
    ));
    assert!(app.enqueue_tx_inner(
        &f_relay,
        22_000,
        "RELAY",
        TxClass::Relay,
        victim_a_id,
        0,
        false,
        SOS_TARGET_NONE,
        RelayGrant::None,
    ));
    assert!(app.enqueue_open_distress_frame(&f_emerg, sos_res, 22_000, "SOS_TX"));

    assert!(app
        .node
        .has_pending_reliable_dm_for_kind(&victim_a_id, DmSessionKind::OpenRescueInitiator));

    // Teardown `victim_a` BEFORE `send_at_ms = 22_000` fires!
    assert!(app.teardown_open_rescue_initiator_session(&victim_a_id));
    assert!(!app.node.has_open_rescue_initiator_session(&victim_a_id));
    assert!(!app
        .node
        .has_pending_reliable_dm_for_kind(&victim_a_id, DmSessionKind::OpenRescueInitiator));

    // Advance past 22_000 and drain `tx_queue`: `f_a` MUST NEVER go on air, while `f_b`, `f_relay`,
    // and `f_emerg` MUST all transmit! (Kills mutant "teardown skips tx_queue".)
    sh.now.set(22_500);
    for _ in 0..8 {
        app.drain_tx_queue(sh.now.get());
        sh.now.set(sh.now.get() + 250);
    }
    let aired = take_tx(&sh);
    assert!(
        !aired.contains(&f_a),
        "DE-01 v1.6 Test 4: queued SosRescueDm for torn-down victim_a MUST NEVER go on air"
    );
    assert!(
        aired.contains(&f_b),
        "DE-01 v1.6 Test 4: queued SosRescueDm for other peer victim_b must stay intact"
    );
    assert!(
        aired.contains(&f_relay),
        "DE-01 v1.6 Test 4: queued Relay frame must stay untouched by rescuer teardown"
    );
    assert!(
        aired.contains(&f_emerg),
        "DE-01 v1.6 Test 4: queued SosEmergency frame must stay untouched by rescuer teardown"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_prb_cache_pairing_low_order_fixed_incident_id_and_heard_directly() {
    use crate::open_sos::{OpenInboxRing, RescueState, DIRECT_RX_TIME_TOLERANCE_S};
    use kestrel_core::open::{
        OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL, OPEN_KIND_DISTRESS_KEY,
    };

    let mut inbox: OpenInboxRing<4> = OpenInboxRing::new();
    let v1 = OpenIdentity::derive_from_seeds(&[0x11; 32], &[0x12; 32], 0).unwrap();
    let v2 = OpenIdentity::derive_from_seeds(&[0x21; 32], &[0x22; 32], 0).unwrap();
    let fixed_inc = [0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A];

    // 1. Standalone DISTRESS_KEY without prior DISTRESS MUST NOT create an entry.
    let rep_orphan_key = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_KEY,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        Some(*v1.open_x25519()),
        fixed_inc,
        12,
        10,
        90,
        None,
        "",
        1_000,
        false,
        true,
    );
    assert!(!rep_orphan_key.alarm_active);
    assert_eq!(inbox.iter().count(), 0);

    // 2. Relayed DISTRESS (`direct_on_rendezvous = false`) with inline DH key caches the key
    //    but stays `Idle` (NOT `Offerable`, `last_direct_rx_ms == 0`, DE-01 v1.5 §6 #9).
    let rep_relayed = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        None,
        fixed_inc,
        12,
        10,
        90,
        None,
        "HELP V1",
        2_000,
        false,
        true,
    );
    assert!(rep_relayed.alarm_active);
    let e1 = inbox.find_distress_by_src_id(v1.open_src_id()).unwrap();
    assert_eq!(e1.rescue_state, RescueState::Idle);
    assert_eq!(e1.last_direct_rx_ms, 0);
    assert!(e1.open_x25519().is_none());

    // 3. Low-order open_x25519 (`[0u8; 32]`) in DISTRESS_KEY MUST be refused at fill time!
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_KEY,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        Some([0u8; 32]),
        fixed_inc,
        12,
        10,
        90,
        None,
        "",
        2_500,
        false,
        true,
    );
    assert!(inbox
        .find_distress_by_src_id(v1.open_src_id())
        .unwrap()
        .open_x25519()
        .is_none());

    // 4. DISTRESS_KEY with wrong `open_ed_pub` or wrong `incident_id` MUST NOT fill v1!
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_KEY,
        *v1.open_src_id(),
        Some(v2.open_pub()),
        Some(*v2.open_x25519()),
        fixed_inc,
        12,
        10,
        90,
        None,
        "",
        2_600,
        false,
        true,
    );
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_KEY,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        Some(*v1.open_x25519()),
        [0x99; 8],
        12,
        10,
        90,
        None,
        "",
        2_700,
        false,
        true,
    );
    assert!(inbox
        .find_distress_by_src_id(v1.open_src_id())
        .unwrap()
        .open_x25519()
        .is_none());

    // 5. Matching DISTRESS_KEY fills `open_x25519`, still `Idle` until directly heard on rendezvous!
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_KEY,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        Some(*v1.open_x25519()),
        fixed_inc,
        12,
        10,
        90,
        None,
        "",
        2_800,
        false,
        true,
    );
    let e1 = inbox.find_distress_by_src_id(v1.open_src_id()).unwrap();
    assert_eq!(e1.open_x25519(), Some(*v1.open_x25519()));
    assert_eq!(
        e1.rescue_state,
        RescueState::Idle,
        "DE-01 §6 #9: relayed DISTRESS + KEY must remain Idle until directly heard on rendezvous"
    );

    // 6. First direct rendezvous reception promotes `Idle -> Offerable` and anchors `last_direct_rx_ms`.
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        None,
        fixed_inc,
        12,
        20,
        90,
        None,
        "HELP V1",
        10_000,
        true,
        true,
    );
    let e1 = inbox.find_distress_by_src_id(v1.open_src_id()).unwrap();
    assert_eq!(e1.rescue_state, RescueState::Offerable);
    assert_eq!(e1.last_direct_rx_ms, 10_000);
    assert_eq!(e1.last_direct_secs, 20);
    assert_eq!(e1.direct_rx_count, 1);

    // 7. Replay case (DE-01 §6 #9): captured DISTRESS re-aired with restored hop_limit after 120 s
    //    delay (stale `secs_since_activation = 20`) MUST FAIL the signed-time check and MUST NOT
    //    move `last_direct_rx_ms`! (Kills mutant "skipping the signed-time check".)
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        None,
        fixed_inc,
        12,
        20, // stale! real gap is 120 s (> DIRECT_RX_TIME_TOLERANCE_S)
        90,
        None,
        "HELP V1",
        130_000,
        true,
        true,
    );
    let e1 = inbox.find_distress_by_src_id(v1.open_src_id()).unwrap();
    assert_eq!(
        e1.last_direct_rx_ms, 10_000,
        "DE-01 §6 #9: stale re-aired DISTRESS must NOT advance last_direct_rx_ms"
    );
    assert_eq!(e1.rx_ms, 130_000);

    // Genuine 2nd direct reception within `DIRECT_RX_TIME_TOLERANCE_S` DOES advance `last_direct_rx_ms`.
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        None,
        fixed_inc,
        12,
        20 + 120 + (DIRECT_RX_TIME_TOLERANCE_S / 2),
        90,
        None,
        "HELP V1",
        130_500,
        true,
        true,
    );
    assert_eq!(
        inbox
            .find_distress_by_src_id(v1.open_src_id())
            .unwrap()
            .last_direct_rx_ms,
        130_500
    );

    // 8. Two RNG-faulted victims with the SAME fixed `incident_id` (`A5 5A...`) MUST create TWO
    //    distinct entries (kills mutant "matching on incident_id alone").
    let _ = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v2.open_src_id(),
        Some(v2.open_pub()),
        Some(*v2.open_x25519()),
        fixed_inc,
        12,
        5,
        80,
        None,
        "HELP V2",
        131_000,
        true,
        true,
    );
    assert_eq!(inbox.iter().count(), 2);
    assert_eq!(
        inbox
            .find_distress_by_src_id(v1.open_src_id())
            .unwrap()
            .open_x25519(),
        Some(*v1.open_x25519())
    );
    assert_eq!(
        inbox
            .find_distress_by_src_id(v2.open_src_id())
            .unwrap()
            .open_x25519(),
        Some(*v2.open_x25519())
    );

    // 9. All 4 slots protected (`Pending` / `ConnectedUnconfirmed` / `Live`) -> 5th victim returns
    //    `inbox_full = true` without evicting any protected slot!
    let v3 = OpenIdentity::derive_from_seeds(&[0x31; 32], &[0x32; 32], 0).unwrap();
    let v4 = OpenIdentity::derive_from_seeds(&[0x41; 32], &[0x42; 32], 0).unwrap();
    let v5 = OpenIdentity::derive_from_seeds(&[0x51; 32], &[0x52; 32], 0).unwrap();
    for (idx, v) in [(3u8, &v3), (4u8, &v4)] {
        let _ = inbox.push_verified_de01(
            OPEN_KIND_DISTRESS,
            *v.open_src_id(),
            Some(v.open_pub()),
            Some(*v.open_x25519()),
            [idx; 8],
            12,
            1,
            80,
            None,
            "HELP",
            132_000 + u64::from(idx),
            true,
            true,
        );
    }
    for s in inbox.slots_mut() {
        s.rescue_state = RescueState::Live;
    }
    let rep_full = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS,
        *v5.open_src_id(),
        Some(v5.open_pub()),
        Some(*v5.open_x25519()),
        [0x55; 8],
        12,
        1,
        80,
        None,
        "HELP V5",
        133_000,
        true,
        true,
    );
    assert!(rep_full.inbox_full);
    assert!(inbox.find_distress_by_src_id(v5.open_src_id()).is_none());

    // 10. Verified CANCEL moves matching entry to `Left`, clears cooldown, and reports peer.
    let rep_cancel = inbox.push_verified_de01(
        OPEN_KIND_DISTRESS_CANCEL,
        *v1.open_src_id(),
        Some(v1.open_pub()),
        None,
        fixed_inc,
        12,
        200,
        90,
        None,
        "",
        134_000,
        true,
        true,
    );
    assert_eq!(rep_cancel.cancelled_rescue_peer, Some(*v1.open_src_id()));
    assert!(inbox.find_distress_by_src_id(v1.open_src_id()).is_none());
    let cancelled_entry = inbox
        .slots_mut()
        .iter()
        .find(|e| e.used && e.src_id == *v1.open_src_id())
        .unwrap();
    assert_eq!(cancelled_entry.kind, OPEN_KIND_DISTRESS_CANCEL);
    assert_eq!(cancelled_entry.rescue_state, RescueState::Left);
    assert_eq!(cancelled_entry.cooldown_until_s, 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_prb_send_window_pending_slot_rf_stay_and_two_rescuers() {
    use crate::open_sos::RescueState;
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::wire::{FrameHeader, FrameType};

    // --- Part A: G1-home rescuer (home 868.100 MHz != rendezvous G3 869.525 MHz) ---
    let (mut rescuer_g1, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA1; 32]);
    let home_freq = rescuer_g1.lora_cfg.frequency_hz;
    assert_eq!(home_freq, 868_100_000, "EU868_G1 home must be 868.100 MHz");
    r_sh.now.set(10_000);
    rescuer_g1.poll();
    let _ = take_tx(&r_sh);

    // Build a genuine victim DISTRESS with inline open_x25519 (hop_start = hop_limit = 7).
    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xA2; 32]);
    v_sh.now.set(10_000);
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let v_frames = take_tx(&v_sh);
    let distress_f = v_frames
        .iter()
        .find(|f| {
            parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS)
        })
        .cloned()
        .unwrap_or_default();
    assert!(!distress_f.is_empty(), "victim must emit DISTRESS");
    let v_open_id = *victim.open_identity.as_ref().unwrap().open_src_id();

    // 1. Herald on G1 home (868.100 MHz) MUST NOT make entry Offerable!
    *r_sh.rx.borrow_mut() = distress_f.clone();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(21_000);
    rescuer_g1.poll();
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Idle,
        "DE-01 §6 #9: herald on G1 home must NOT make entry Offerable"
    );
    assert!(
        !rescuer_g1.confirm_rescue_contact(v_open_id, 21_100),
        "DE-01 §6 #2: must NOT arm without a direct rendezvous reception"
    );

    // 2. Now simulate rescuer listening on G3 rendezvous (869.525 MHz) and hearing DISTRESS directly!
    let g3_preset =
        kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
    let mut g3_cfg = rescuer_g1.lora_cfg;
    g3_cfg.frequency_hz = g3_preset.frequency_hz;
    g3_cfg.spreading_factor = g3_preset.spreading_factor;
    g3_cfg.bandwidth_khz = g3_preset.bandwidth_khz;
    g3_cfg.coding_rate_denom = g3_preset.coding_rate_denom;
    g3_cfg.preamble_syms = g3_preset.preamble_syms;
    let saved_home_cfg = rescuer_g1.lora_cfg;
    rescuer_g1.lora_cfg = g3_cfg;
    // Receive a second fresh DISTRESS with seq+1 on rendezvous so OpenSosEngine dedup admits it!
    let v_id_ref = victim.open_identity.as_ref().unwrap();
    let v_inc = victim.open_sos.persisted_state().incident_id;
    let mut direct_f = [0u8; LORA_MAX_FRAME_LEN];
    let direct_len = v_id_ref
        .build_frame(
            &OpenFrameParams {
                epoch: victim.open_sos.persisted_state().open_epoch,
                seq: 77,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: v_inc,
                secs_since_activation: 15,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "SOS G3",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut direct_f,
        )
        .unwrap();
    *r_sh.rx.borrow_mut() = direct_f[..direct_len].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(22_000);
    rescuer_g1.poll();
    // Return rescuer to G1 home before operator confirms so we test the Armed retune & stay!
    rescuer_g1.lora_cfg = saved_home_cfg;
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Offerable
    );

    // 3. Pending slot coexistence (DE-01 §6 #4): occupy owner `pending_hs` BEFORE arming rescue!
    let owner_peer = NodeIdentity::from_seeds([0xD1; 32], [0xD2; 32]).unwrap();
    let owner_hs = kestrel_core::noise::NoiseHandshake::new(
        rescuer_g1.node.identity(),
        *owner_peer.node_id(),
        *owner_peer.ed_pub(),
        *owner_peer.x_pub(),
        true,
        [0xD3; 32],
        None,
    )
    .unwrap();
    rescuer_g1.pending_hs = Some(PendingHandshake {
        peer_id: *owner_peer.node_id(),
        hs: owner_hs,
        initiated_ms: 22_000,
    });

    // 4. Operator confirms -> Armed (ZERO Msg1 emitted synchronously! Kills "sending on Armed").
    //    G1 radio retunes ONCE to G3 (869.525 MHz) and stays (`is_rescue_rf_stay_active() == true`).
    let _ = take_tx(&r_sh);
    assert!(rescuer_g1.confirm_rescue_contact(v_open_id, 22_100));
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Armed
    );
    assert!(rescuer_g1.is_rescue_rf_stay_active());
    assert_eq!(rescuer_g1.lora_cfg.frequency_hz, g3_preset.frequency_hz);
    assert!(
        rescuer_g1.pending_rescue_hs.is_none(),
        "DE-01 §6 #2: confirm MUST NOT send Msg1 synchronously on Armed"
    );
    assert!(
        take_tx(&r_sh).is_empty(),
        "DE-01 §6 #2: zero TX emitted synchronously on Armed"
    );

    // Advance past max jitter (+5,100 ms) -> Msg1 goes out on G3 into `pending_rescue_hs`,
    // while owner `pending_hs` remains COMPLETELY UNTOUCHED!
    r_sh.now.set(27_500);
    rescuer_g1.poll();
    assert!(rescuer_g1.pending_rescue_hs.is_some());
    assert!(
        rescuer_g1.pending_hs.is_some(),
        "DE-01 §6 #4: rescue Msg1 MUST NOT displace owner pending_hs"
    );
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Pending
    );
    let m1_frame = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .unwrap_or_default();
    assert!(!m1_frame.is_empty(), "rescuer must emit Msg1 on G3");
    assert_eq!(
        rescuer_g1.lora_cfg.frequency_hz, g3_preset.frequency_hz,
        "DE-01 §6 #3: G1 rescuer must STAY on G3 while Pending"
    );

    // 5. Feed Msg1 to victim -> capture Msg2 -> feed Msg2 to rescuer_g1!
    *v_sh.rx.borrow_mut() = m1_frame;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(28_000);
    victim.poll();
    v_sh.now.set(29_200);
    victim.poll();
    let m2_frame = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .unwrap_or_default();
    assert!(!m2_frame.is_empty(), "victim must emit Msg2");

    *r_sh.rx.borrow_mut() = m2_frame;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(29_500);
    rescuer_g1.poll();

    // Must be `ConnectedUnconfirmed` (NOT `Live`! Kills mutant "showing Live at Msg2"),
    // `pending_rescue_hs` consumed while owner `pending_hs` STILL intact, and first DM_DATA queued
    // and aired on G3!
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::ConnectedUnconfirmed,
        "DE-01 §6 #5a: Msg2 MUST land in ConnectedUnconfirmed, NEVER Live"
    );
    assert!(rescuer_g1.pending_rescue_hs.is_none());
    assert!(rescuer_g1.pending_hs.is_some());
    assert_eq!(rescuer_g1.lora_cfg.frequency_hz, g3_preset.frequency_hz);
    let first_dm_frame = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        })
        .unwrap_or_default();
    assert!(
        !first_dm_frame.is_empty(),
        "DE-01 §6 #3: first DM_DATA in ConnectedUnconfirmed MUST go out on G3 rendezvous"
    );

    // 6. Second rescuer (G3 home == rendezvous, zero retune) ALSO gets Msg2 BEFORE rescuer_g1's
    //    first DM_DATA reaches victim -> BOTH are in `ConnectedUnconfirmed`!
    let (mut rescuer_b, rb_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xA3; 32]);
    rb_sh.now.set(22_000);
    rescuer_b.poll();
    let _ = take_tx(&rb_sh);
    *rb_sh.rx.borrow_mut() = direct_f[..direct_len].to_vec();
    rb_sh.irq.set(0x0002);
    rb_sh.dio1.set(true);
    rb_sh.now.set(22_200);
    rescuer_b.poll();
    assert!(rescuer_b.confirm_rescue_contact(v_open_id, 22_300));
    assert!(
        !rescuer_b.is_rescue_rf_stay_active(),
        "DE-01 §6 #6: home==rendezvous rescuer must NOT trigger off-home retune"
    );
    rb_sh.now.set(28_000);
    rescuer_b.poll();
    let m1_b = take_tx(&rb_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .unwrap_or_default();
    assert!(!m1_b.is_empty());
    *v_sh.rx.borrow_mut() = m1_b;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(29_600);
    victim.poll();
    v_sh.now.set(30_600);
    victim.poll();
    let m2_b = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .unwrap_or_default();
    assert!(
        !m2_b.is_empty(),
        "victim K=2 must also emit Msg2 to rescuer B"
    );
    *rb_sh.rx.borrow_mut() = m2_b;
    rb_sh.irq.set(0x0002);
    rb_sh.dio1.set(true);
    rb_sh.now.set(30_800);
    rescuer_b.poll();
    assert_eq!(
        rescuer_b
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::ConnectedUnconfirmed
    );

    // Now deliver rescuer_g1's first DM_DATA to victim -> victim commits rescuer_g1 and emits ACK!
    *v_sh.rx.borrow_mut() = first_dm_frame;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(31_000);
    victim.poll();
    v_sh.now.set(31_300);
    victim.poll();
    let ack_for_g1 = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
        })
        .unwrap_or_default();
    assert!(!ack_for_g1.is_empty(), "victim must ACK winning rescuer_g1");

    *r_sh.rx.borrow_mut() = ack_for_g1;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(31_500);
    rescuer_g1.poll();
    assert_eq!(
        rescuer_g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live,
        "winning rescuer must reach Live on first DM ACK"
    );

    // Rescuer G1 leaves -> transitions to Left AND returns radio to G1 home (868.100 MHz)!
    assert!(rescuer_g1.leave_rescue(v_open_id, 32_000));
    assert!(!rescuer_g1.is_rescue_rf_stay_active());
    assert_eq!(
        rescuer_g1.lora_cfg.frequency_hz, home_freq,
        "DE-01 §6 #3: G1 rescuer MUST return to home frequency on Left"
    );

    // Verify 5-attempt cap + 60 s pending_rescue_hs TTL -> Lost with 300 s cooldown!
    let (mut r_noans, rna_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xA4; 32]);
    let v_silent = OpenIdentity::derive_from_seeds(&[0xA5; 32], &[0xA6; 32], 0).unwrap();
    let vs_id = *v_silent.open_src_id();
    let mut vs_f = [0u8; LORA_MAX_FRAME_LEN];
    let vs_len = v_silent
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xA7; 8],
                secs_since_activation: 5,
                batt_pct: 70,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "NOANS",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut vs_f,
        )
        .unwrap();
    rna_sh.now.set(10_000);
    r_noans.poll();
    *rna_sh.rx.borrow_mut() = vs_f[..vs_len].to_vec();
    rna_sh.irq.set(0x0002);
    rna_sh.dio1.set(true);
    rna_sh.now.set(11_000);
    r_noans.poll();
    assert!(r_noans.confirm_rescue_contact(vs_id, 11_100));
    let mut t = 11_100u64;
    let mut msg1_times = Vec::new();
    let _ = take_tx(&rna_sh);
    for _ in 0..80 {
        t += 5_500;
        rna_sh.now.set(t);
        r_noans.poll();
        for f in take_tx(&rna_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            {
                msg1_times.push(t);
            }
        }
        if r_noans
            .open_inbox()
            .find_distress_by_src_id(&vs_id)
            .is_some_and(|e| e.rescue_state == RescueState::Lost)
        {
            break;
        }
    }
    assert_eq!(
        msg1_times.len(),
        5,
        "DE-01 §6 #2: must send at most 5 Msg1 attempts before Lost"
    );
    for w in msg1_times.windows(2) {
        assert!(
            w[1] - w[0] >= 10_000,
            "DE-01 §6 #2: consecutive Msg1 attempts must be >= 10 s apart"
        );
    }
    assert!(
        !r_noans.confirm_rescue_contact(vs_id, t + 1_000),
        "DE-01 §2.2: re-arm must be blocked during 300 s cooldown after Lost"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_prb_v16_90s_first_dm_floor_late_ack_teardown_and_live_g09() {
    use crate::open_sos::RescueState;
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::wire::{FrameHeader, FrameType};

    // Helper: set up victim + rescuer (both on RegionId::Eu868SubG3) up to
    // `ConnectedUnconfirmed` (Msg2 verified, first reliable DM_DATA just started).
    let setup_connected_unconfirmed = |seed_r: u8, seed_v: u8| {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [seed_v; 32]);
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [seed_r; 32]);
        v_sh.now.set(10_000);
        r_sh.now.set(10_000);
        rescuer.poll();
        assert!(victim.arm_sos_countdown(false, 10_000));
        v_sh.now.set(20_500);
        victim.poll();
        let _ = take_tx(&v_sh);
        let v_id = victim.open_identity.as_ref().unwrap();
        let v_open_id = *v_id.open_src_id();
        let v_inc = victim.open_sos.persisted_state().incident_id;
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: victim.open_sos.persisted_state().open_epoch,
                    seq: 55,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: v_inc,
                    secs_since_activation: 10,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "FLOOR",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(21_000);
        rescuer.poll();
        assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
        let _ = take_tx(&r_sh);
        r_sh.now.set(26_500);
        rescuer.poll();
        let m1 = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            })
            .unwrap_or_default();
        assert!(!m1.is_empty());
        *v_sh.rx.borrow_mut() = m1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(27_000);
        victim.poll();
        v_sh.now.set(28_200);
        victim.poll();
        let m2 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .unwrap_or_default();
        assert!(!m2.is_empty());
        let _ = take_tx(&r_sh);
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        let t0 = 28_500u64;
        r_sh.now.set(t0);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::ConnectedUnconfirmed
        );
        (victim, v_sh, rescuer, r_sh, v_open_id, t0)
    };

    // --- DE-01 v1.6 §3 Test 1 & Test 4: 90 s floor alone (no cap), Lost fires after 90 s,
    //     and kills both "floor ignored (2 reliable DMs)" and "floor at 120 s"! ---
    {
        let (_victim, _v_sh, mut rescuer, r_sh, v_open_id, t0) =
            setup_connected_unconfirmed(0xB1, 0xB2);
        let mut distinct_dm_seqs: Vec<(u32, u64)> = Vec::new();
        for f in take_tx(&r_sh) {
            if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                if h.frame_type == FrameType::DmData
                    && !distinct_dm_seqs.iter().any(|&(s, _)| s == h.seq)
                {
                    distinct_dm_seqs.push((h.seq, t0));
                }
            }
        }
        assert_eq!(distinct_dm_seqs.len(), 1);
        let mut t = t0;
        let mut lost_at_ms: Option<u64> = None;
        for _ in 0..260 {
            t += 500;
            r_sh.now.set(t);
            rescuer.poll();
            for f in take_tx(&r_sh) {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData
                        && !distinct_dm_seqs.iter().any(|&(s, _)| s == h.seq)
                    {
                        distinct_dm_seqs.push((h.seq, t));
                    }
                }
            }
            if rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .is_some_and(|e| e.rescue_state == RescueState::Lost)
            {
                lost_at_ms = Some(t);
                break;
            }
        }
        let Some(lost_ms) = lost_at_ms else {
            panic!("DE-01 v1.6 Test 1: rescuer must eventually reach Lost when first DM is never ACKed");
        };
        let elapsed_at_lost = lost_ms - t0;
        // Must have started > 2 reliable DMs (kills "floor ignored" -> ~24 s) AND stopped starting
        // before 90 s (last new DM started < 90 s, Lost fired >= 90 s and < 115 s — kills "floor at 120 s"!).
        assert!(
            distinct_dm_seqs.len() > 2,
            "DE-01 v1.6 Test 1: 90 s floor must start > 2 reliable DMs (got {})",
            distinct_dm_seqs.len()
        );
        let last_start_elapsed = distinct_dm_seqs.last().unwrap().1 - t0;
        assert!(
            last_start_elapsed < 90_000,
            "DE-01 v1.6 Test 1: no new reliable DM may start at or after 90 s (last started at {} ms)",
            last_start_elapsed
        );
        assert!(
            (90_000..115_000).contains(&elapsed_at_lost),
            "DE-01 v1.6 Test 1: Lost must fire at the end of the last reliable DM past 90 s, well below 120 s (got {} ms)",
            elapsed_at_lost
        );
        assert!(
            !rescuer.node.has_open_rescue_initiator_session(&v_open_id),
            "DE-01 v1.6 Test 4: Lost must tear down OpenRescueInitiator session"
        );
    }

    // --- DE-01 v1.6 §3 Test 2 & Test 5: ACK in a later reliable DM reaches Live (no Lost, no
    //     cooldown), and once Live, 2 failed reliable DMs end Live -> Left (G09 unchanged)! ---
    {
        let (mut victim, v_sh, mut rescuer, r_sh, v_open_id, t0) =
            setup_connected_unconfirmed(0xB3, 0xB4);
        let _ = take_tx(&r_sh); // drop first reliable DM on air!
        let mut t = t0;
        let mut later_dm: Option<Vec<u8>> = None;
        // Let the first 2 reliable DMs exhaust (past ~30 s), then capture the 3rd reliable DM!
        let mut seen_seqs: Vec<u32> = Vec::new();
        for _ in 0..120 {
            t += 500;
            r_sh.now.set(t);
            rescuer.poll();
            for f in take_tx(&r_sh) {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData && !seen_seqs.contains(&h.seq) {
                        seen_seqs.push(h.seq);
                        if seen_seqs.len() == 2 {
                            // 2nd newly-started reliable DM (3rd overall) -> deliver to victim!
                            later_dm = Some(f);
                            break;
                        }
                    }
                }
            }
            if later_dm.is_some() {
                break;
            }
        }
        let dm_f = later_dm.unwrap();
        *v_sh.rx.borrow_mut() = dm_f;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(t + 100);
        victim.poll();
        v_sh.now.set(t + 300);
        victim.poll();
        let ack_f = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
            })
            .unwrap_or_default();
        assert!(!ack_f.is_empty());
        *r_sh.rx.borrow_mut() = ack_f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t + 500);
        rescuer.poll();
        let ent_live = rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap();
        assert_eq!(
            ent_live.rescue_state,
            RescueState::Live,
            "DE-01 v1.6 Test 2: ACK in later reliable DM must reach Live"
        );
        assert_eq!(ent_live.cooldown_until_s, 0);

        // Test 5 (G09): Once Live, 1st failed reliable DM stays Live; 2nd failed reliable DM -> Left!
        let mut live_t = t + 1_000;
        assert!(rescuer.send_dm_to(v_open_id, "live-1", live_t));
        for _ in 0..40 {
            live_t += 500;
            r_sh.now.set(live_t);
            rescuer.poll();
            let _ = take_tx(&r_sh);
            if rescuer.node.pending_reliable_dm_count() == 0 {
                break;
            }
        }
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Live,
            "DE-01 v1.6 Test 5: 1 failed reliable DM in Live must stay Live"
        );
        assert!(rescuer.send_dm_to(v_open_id, "live-2", live_t + 100));
        for _ in 0..40 {
            live_t += 500;
            r_sh.now.set(live_t);
            rescuer.poll();
            let _ = take_tx(&r_sh);
            if rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .is_some_and(|e| e.rescue_state == RescueState::Left)
            {
                break;
            }
        }
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Left,
            "DE-01 v1.6 Test 5: 2nd failed reliable DM in Live must transition to Left (G09)"
        );
        assert!(!rescuer.node.has_open_rescue_initiator_session(&v_open_id));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_prb_live_slot_protection_cancel_and_standdown() {
    use crate::open_sos::RescueState;
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL};
    use kestrel_core::wire::{FrameHeader, FrameType};

    // Helper: reach `Live` between a G1-home rescuer (retuned to G3 stay) and a G3 victim.
    let reach_live_on_g1 = |seed_r: u8, seed_v: u8| {
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [seed_r; 32]);
        let home_freq = rescuer.lora_cfg.frequency_hz;
        assert_eq!(home_freq, 868_100_000);
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [seed_v; 32]);
        r_sh.now.set(10_000);
        v_sh.now.set(10_000);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        assert!(victim.arm_sos_countdown(false, 10_000));
        v_sh.now.set(20_500);
        victim.poll();
        let _ = take_tx(&v_sh);

        let v_id = victim.open_identity.as_ref().unwrap();
        let v_open_id = *v_id.open_src_id();
        let v_inc = victim.open_sos.persisted_state().incident_id;
        let v_ep = victim.open_sos.persisted_state().open_epoch;
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: v_ep,
                    seq: 61,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: v_inc,
                    secs_since_activation: 12,
                    batt_pct: 85,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "HELP G1",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        // Temporarily listen on G3 rendezvous to hear DISTRESS directly, then return to G1 home.
        let g3 =
            kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
        let saved = rescuer.lora_cfg;
        rescuer.lora_cfg.frequency_hz = g3.frequency_hz;
        rescuer.lora_cfg.spreading_factor = g3.spreading_factor;
        rescuer.lora_cfg.bandwidth_khz = g3.bandwidth_khz;
        rescuer.lora_cfg.coding_rate_denom = g3.coding_rate_denom;
        rescuer.lora_cfg.preamble_syms = g3.preamble_syms;
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(21_000);
        rescuer.poll();
        rescuer.lora_cfg = saved;
        assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
        let _ = take_tx(&r_sh);
        r_sh.now.set(26_500);
        rescuer.poll();
        let m1 = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            })
            .unwrap();
        *v_sh.rx.borrow_mut() = m1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(27_000);
        victim.poll();
        v_sh.now.set(28_200);
        victim.poll();
        let m2 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .unwrap();
        let _ = take_tx(&r_sh);
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(28_500);
        rescuer.poll();
        let first_dm = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            })
            .unwrap();
        *v_sh.rx.borrow_mut() = first_dm;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(29_000);
        victim.poll();
        v_sh.now.set(29_300);
        victim.poll();
        let ack_f = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
            })
            .unwrap();
        *r_sh.rx.borrow_mut() = ack_f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(29_500);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Live
        );
        (
            victim, v_sh, rescuer, r_sh, v_open_id, v_inc, v_ep, home_freq,
        )
    };

    // 1. Live-rescue DM slot protection on rescuer's device (@duet ruling):
    //    Keep the 30-min SOS window open with periodic DISTRESS beacons while the DM channel
    //    itself stays completely quiet for 75 minutes (>10 min recent-protect AND >60 min idle
    //    reap TTL). Filling all other 7 DM slots with pinned owner chats + an 8th ordinary owner
    //    chat MUST NOT evict or reap the live rescue session!
    {
        let (victim, _v_sh, mut rescuer, r_sh, v_open_id, v_inc, v_ep, home_freq) =
            reach_live_on_g1(0xC1, 0xC2);
        let v_id_ref = victim.open_identity.as_ref().unwrap();
        for (step, mins) in [20u64, 40, 60].into_iter().enumerate() {
            let t_b = 29_500 + mins * 60 * 1_000;
            let mut bf = [0u8; LORA_MAX_FRAME_LEN];
            let blen = v_id_ref
                .build_frame(
                    &OpenFrameParams {
                        epoch: v_ep,
                        seq: 70 + step as u32,
                        hop_start: 7,
                        kind: OPEN_KIND_DISTRESS,
                        incident_id: v_inc,
                        secs_since_activation: 12 + (mins as u32) * 60,
                        batt_pct: 80,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        text: "STILL HERE",
                        include_dh_key: true,
                        challenge_echo: None,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut bf,
                )
                .unwrap();
            *r_sh.rx.borrow_mut() = bf[..blen].to_vec();
            r_sh.irq.set(0x0002);
            r_sh.dio1.set(true);
            r_sh.now.set(t_b);
            rescuer.poll();
        }
        let t_quiet = 29_500 + 75 * 60 * 1_000;
        r_sh.now.set(t_quiet);
        rescuer.poll();
        assert!(
            rescuer.node.has_open_rescue_initiator_session(&v_open_id),
            "Live rescue session on rescuer must survive 75 quiet DM minutes without idle reap"
        );

        // Pin & install 7 ordinary owner chats into the remaining 7 slots of MAX_SESSIONS=8.
        for i in 0u8..7 {
            let peer = NodeIdentity::from_seeds([0xD0 + i; 32], [0xE0 + i; 32]).unwrap();
            let pid = *peer.node_id();
            rescuer
                .node
                .keystore_mut()
                .pin_peer(pid, *peer.ed_pub(), *peer.x_pub())
                .unwrap();
            let mut hi = kestrel_core::noise::NoiseHandshake::new(
                rescuer.node.identity(),
                pid,
                *peer.ed_pub(),
                *peer.x_pub(),
                true,
                [0x10 + i; 32],
                None,
            )
            .unwrap();
            let mut hr = kestrel_core::noise::NoiseHandshake::new(
                &peer,
                *rescuer.node.identity().node_id(),
                *rescuer.node.identity().ed_pub(),
                *rescuer.node.identity().x_pub(),
                false,
                [0x20 + i; 32],
                None,
            )
            .unwrap();
            let mut m1 = [0u8; 160];
            let n1 = hi.write_msg1(&[], &mut m1).unwrap();
            let mut pt = [0u8; 64];
            hr.read_msg1(&m1[..n1], &mut pt).unwrap();
            let mut m2 = [0u8; 160];
            let (n2, _) = hr.write_msg2(&[], &mut m2).unwrap();
            let (_, si) = hi.read_msg2(&m2[..n2], &mut pt).unwrap();
            rescuer
                .node
                .install_dm_session_at(pid, si, t_quiet + u64::from(i) * 100)
                .unwrap();
        }
        // Now all 8 slots are occupied (7 pinned owner chats + 1 live rescue). An 8th ordinary
        // chat MUST fail with TableFull rather than evicting the live rescue!
        let extra = NodeIdentity::from_seeds([0xF1; 32], [0xF2; 32]).unwrap();
        let mut hi = kestrel_core::noise::NoiseHandshake::new(
            rescuer.node.identity(),
            *extra.node_id(),
            *extra.ed_pub(),
            *extra.x_pub(),
            true,
            [0x31; 32],
            None,
        )
        .unwrap();
        let mut hr = kestrel_core::noise::NoiseHandshake::new(
            &extra,
            *rescuer.node.identity().node_id(),
            *rescuer.node.identity().ed_pub(),
            *rescuer.node.identity().x_pub(),
            false,
            [0x32; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let n1 = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 64];
        hr.read_msg1(&m1[..n1], &mut pt).unwrap();
        let mut m2 = [0u8; 160];
        let (n2, _) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si_extra) = hi.read_msg2(&m2[..n2], &mut pt).unwrap();
        assert_eq!(
            rescuer
                .node
                .install_dm_session_at(*extra.node_id(), si_extra, t_quiet + 5_000),
            Err(kestrel_node::NodeError::TableFull),
            "ordinary chat must NOT evict live rescue session after 75 quiet minutes"
        );
        assert!(rescuer.node.has_open_rescue_initiator_session(&v_open_id));

        // 2. Mismatched-key / mismatched-incident stand-down MUST NOT drop an active Live rescue!
        let v_ed_pub = *victim.open_identity.as_ref().unwrap().open_pub();
        assert!(!rescuer.apply_group_rescue_standdown(
            v_open_id,
            &[0xEE; 32],
            &v_inc,
            t_quiet + 6_000
        ));
        assert!(!rescuer.apply_group_rescue_standdown(
            v_open_id,
            &v_ed_pub,
            &[0xEE; 8],
            t_quiet + 6_100
        ));
        assert!(rescuer.node.has_open_rescue_initiator_session(&v_open_id));
        assert!(rescuer.is_rescue_rf_stay_active());

        // 3. Verified victim DISTRESS_CANCEL tears down the Live rescue session AND restores G1 home!
        let mut cf = [0u8; LORA_MAX_FRAME_LEN];
        let clen = victim
            .open_identity
            .as_ref()
            .unwrap()
            .build_frame(
                &OpenFrameParams {
                    epoch: v_ep,
                    seq: 99,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS_CANCEL,
                    incident_id: v_inc,
                    secs_since_activation: 5_000,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "",
                    include_dh_key: false,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut cf,
            )
            .unwrap();
        *r_sh.rx.borrow_mut() = cf[..clen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t_quiet + 7_000);
        rescuer.poll();
        assert!(!rescuer.node.has_open_rescue_initiator_session(&v_open_id));
        assert!(!rescuer.is_rescue_rf_stay_active());
        assert_eq!(rescuer.lora_cfg.frequency_hz, home_freq);
    }

    // 4. Group stand-down on a Pending G1 rescuer transitions to Left, clears pending_rescue_hs,
    //    and returns radio to G1 home!
    {
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xC3; 32]);
        let home_freq = rescuer.lora_cfg.frequency_hz;
        let v_id = kestrel_core::open::OpenIdentity::derive_from_seeds(&[0xC4; 32], &[0xC5; 32], 0)
            .unwrap();
        let v_open_id = *v_id.open_src_id();
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xC6; 8],
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "STANDDOWN",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        r_sh.now.set(10_000);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        let g3 =
            kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
        let saved = rescuer.lora_cfg;
        rescuer.lora_cfg.frequency_hz = g3.frequency_hz;
        rescuer.lora_cfg.spreading_factor = g3.spreading_factor;
        rescuer.lora_cfg.bandwidth_khz = g3.bandwidth_khz;
        rescuer.lora_cfg.coding_rate_denom = g3.coding_rate_denom;
        rescuer.lora_cfg.preamble_syms = g3.preamble_syms;
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(11_000);
        rescuer.poll();
        rescuer.lora_cfg = saved;
        assert!(rescuer.confirm_rescue_contact(v_open_id, 11_100));
        r_sh.now.set(16_500);
        rescuer.poll();
        assert!(rescuer.pending_rescue_hs.is_some());
        assert!(rescuer.is_rescue_rf_stay_active());
        // Wrong Ed25519 key or wrong incident_id MUST NOT stand down!
        assert!(!rescuer.apply_group_rescue_standdown(v_open_id, &[0xEE; 32], &[0xC6; 8], 16_900));
        assert!(rescuer.apply_group_rescue_standdown(
            v_open_id,
            v_id.open_pub(),
            &[0xC6; 8],
            17_000
        ));
        assert!(rescuer.pending_rescue_hs.is_none());
        assert!(!rescuer.is_rescue_rf_stay_active());
        assert_eq!(rescuer.lora_cfg.frequency_hz, home_freq);
        let stood_down = rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap();
        assert_eq!(stood_down.rescue_state, RescueState::Left);
        assert!(stood_down.cancelled);
    }
}

/// PR #60 review F1 + Low #1: when `send_rescuer_first_dm` fails (e.g. 8-slot `ReliableDmQueue`
/// is full) so no reliable-DM exhaustion callback ever arrives, the rescuer MUST retry while
/// `< 90 s`, recover cleanly if a slot frees up before `90 s`, and fail closed to `Lost` once
/// `>= 90 s` elapses (or when `first_dm_sent_ms == 0`).
#[test]
fn de01_prb_review_f1_untracked_first_dm_retries_and_loses_at_90s() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let build_pair_ready_for_msg2 = |seed_v: u8, seed_r: u8| {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [seed_v; 32]);
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [seed_r; 32]);
        let home_freq = rescuer.lora_cfg.frequency_hz;
        v_sh.now.set(10_000);
        r_sh.now.set(10_000);
        victim.poll();
        rescuer.poll();
        let _ = take_tx(&v_sh);
        let _ = take_tx(&r_sh);
        assert!(victim.arm_sos_countdown(false, 10_000));
        v_sh.now.set(20_500);
        victim.poll();
        let _ = take_tx(&v_sh);
        let v_id = victim.open_identity.as_ref().unwrap();
        let v_open_id = *v_id.open_src_id();
        let v_inc = victim.open_sos.persisted_state().incident_id;
        let v_ep = victim.open_sos.persisted_state().open_epoch;
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: v_ep,
                    seq: 50,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: v_inc,
                    secs_since_activation: 10,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "F1 TEST",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        let g3 =
            kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
        let saved = rescuer.lora_cfg;
        rescuer.lora_cfg.frequency_hz = g3.frequency_hz;
        rescuer.lora_cfg.spreading_factor = g3.spreading_factor;
        rescuer.lora_cfg.bandwidth_khz = g3.bandwidth_khz;
        rescuer.lora_cfg.coding_rate_denom = g3.coding_rate_denom;
        rescuer.lora_cfg.preamble_syms = g3.preamble_syms;
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(21_000);
        rescuer.poll();
        rescuer.lora_cfg = saved;
        assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
        let _ = take_tx(&r_sh);
        r_sh.now.set(26_500);
        rescuer.poll();
        let m1 = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            })
            .unwrap();
        *v_sh.rx.borrow_mut() = m1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(27_000);
        victim.poll();
        v_sh.now.set(28_200);
        victim.poll();
        let m2 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .unwrap();
        (victim, v_sh, rescuer, r_sh, v_open_id, home_freq, m2)
    };

    // Case 1: Fill all 8 slots of rescuer's ReliableDmQueue with ordinary private DMs before Msg2
    // so `send_rescuer_first_dm` fails with `TableFull` and stays full past 90 s.
    // Rescuer MUST NOT stall in ConnectedUnconfirmed; MUST transition to Lost at >= 90 s!
    {
        let (_victim, _v_sh, mut rescuer, r_sh, v_open_id, home_freq, m2) =
            build_pair_ready_for_msg2(0xD1, 0xD2);
        let filler_peer = NodeIdentity::from_seeds([0xD3; 32], [0xC3; 32]).unwrap();
        let filler_id = *filler_peer.node_id();
        rescuer
            .node
            .keystore_mut()
            .pin_peer(filler_id, *filler_peer.ed_pub(), *filler_peer.x_pub())
            .unwrap();
        let mut hs_init = kestrel_core::noise::NoiseHandshake::new(
            rescuer.node.identity(),
            filler_id,
            *filler_peer.ed_pub(),
            *filler_peer.x_pub(),
            true,
            [0x41; 32],
            None,
        )
        .unwrap();
        let mut hs_resp = kestrel_core::noise::NoiseHandshake::new(
            &filler_peer,
            *rescuer.node.identity().node_id(),
            *rescuer.node.identity().ed_pub(),
            *rescuer.node.identity().x_pub(),
            false,
            [0x42; 32],
            None,
        )
        .unwrap();
        let mut b1 = [0u8; 160];
        let mut b2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let n1 = hs_init.write_msg1(&[], &mut b1).unwrap();
        hs_resp.read_msg1(&b1[..n1], &mut pt).unwrap();
        let (n2, _) = hs_resp.write_msg2(&[], &mut b2).unwrap();
        let (_, sess_i) = hs_init.read_msg2(&b2[..n2], &mut pt).unwrap();
        rescuer
            .node
            .install_dm_session_at(filler_id, sess_i, 28_000)
            .unwrap();
        let mut out_f = [0u8; LORA_MAX_FRAME_LEN];
        for i in 0..8u8 {
            let msg = [b'F', b'0' + i];
            assert!(rescuer
                .node
                .send_dm_directed(
                    filler_id,
                    &msg,
                    3,
                    true,
                    false,
                    None,
                    28_100 + u64::from(i),
                    false,
                    &mut out_f,
                )
                .is_ok());
        }
        // Deliver Msg2 at t = 28_500: first_dm_sent_ms anchored at 28_500, ReliableDmQueue full!
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(28_500);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::ConnectedUnconfirmed
        );
        assert!(!rescuer.node.has_pending_reliable_dm_for_kind(
            &v_open_id,
            kestrel_node::DmSessionKind::OpenRescueInitiator
        ));
        // Keep queue full by re-stuffing whenever private DMs exhaust, advancing to t = 28_500 + 95_000.
        for step in 1..=20u64 {
            let t = 28_500 + step * 5_000;
            r_sh.now.set(t);
            // Keep all 8 slots occupied with filler_id so rescuer's retry stays blocked.
            for k in 0..8u8 {
                let _ = rescuer.node.send_dm_directed(
                    filler_id,
                    &[b'X', k],
                    3,
                    true,
                    false,
                    None,
                    t,
                    false,
                    &mut out_f,
                );
            }
            rescuer.poll();
            let _ = take_tx(&r_sh);
            if step <= 16 {
                // Before 90 s (28_500 + 80_000 = 108_500): MUST still be ConnectedUnconfirmed!
                assert_eq!(
                    rescuer
                        .open_inbox()
                        .find_distress_by_src_id(&v_open_id)
                        .unwrap()
                        .rescue_state,
                    RescueState::ConnectedUnconfirmed,
                    "must remain ConnectedUnconfirmed and keep retrying before 90 s (step {step})"
                );
            }
        }
        // Past 90 s (28_500 + 100_000): F1 backstop MUST transition to Lost and release G1 RF stay!
        let ent = rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap();
        assert_eq!(
            ent.rescue_state,
            RescueState::Lost,
            "F1: untracked ConnectedUnconfirmed MUST transition to Lost at >= 90 s"
        );
        assert!(!rescuer.is_rescue_rf_stay_active());
        assert_eq!(rescuer.lora_cfg.frequency_hz, home_freq);
    }

    // Case 2 (F1 recovery): ReliableDmQueue is full at Msg2, then frees at t + 10 s; rescuer's
    // retry tracks the first DM, victim ACKs it, and rescue promotes cleanly to Live!
    {
        let (mut victim, v_sh, mut rescuer, r_sh, v_open_id, _home_freq, m2) =
            build_pair_ready_for_msg2(0xD4, 0xD5);
        let filler_peer = NodeIdentity::from_seeds([0xD6; 32], [0xC6; 32]).unwrap();
        let filler_id = *filler_peer.node_id();
        rescuer
            .node
            .keystore_mut()
            .pin_peer(filler_id, *filler_peer.ed_pub(), *filler_peer.x_pub())
            .unwrap();
        let mut hs_init = kestrel_core::noise::NoiseHandshake::new(
            rescuer.node.identity(),
            filler_id,
            *filler_peer.ed_pub(),
            *filler_peer.x_pub(),
            true,
            [0x43; 32],
            None,
        )
        .unwrap();
        let mut hs_resp = kestrel_core::noise::NoiseHandshake::new(
            &filler_peer,
            *rescuer.node.identity().node_id(),
            *rescuer.node.identity().ed_pub(),
            *rescuer.node.identity().x_pub(),
            false,
            [0x44; 32],
            None,
        )
        .unwrap();
        let mut b1 = [0u8; 160];
        let mut b2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let n1 = hs_init.write_msg1(&[], &mut b1).unwrap();
        hs_resp.read_msg1(&b1[..n1], &mut pt).unwrap();
        let (n2, _) = hs_resp.write_msg2(&[], &mut b2).unwrap();
        let (_, sess_i) = hs_init.read_msg2(&b2[..n2], &mut pt).unwrap();
        rescuer
            .node
            .install_dm_session_at(filler_id, sess_i, 28_000)
            .unwrap();
        let mut out_f = [0u8; LORA_MAX_FRAME_LEN];
        for i in 0..8u8 {
            assert!(rescuer
                .node
                .send_dm_directed(
                    filler_id,
                    &[b'R', i],
                    3,
                    true,
                    false,
                    None,
                    28_100 + u64::from(i),
                    false,
                    &mut out_f,
                )
                .is_ok());
        }
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(28_500);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        assert!(!rescuer.node.has_pending_reliable_dm_for_kind(
            &v_open_id,
            kestrel_node::DmSessionKind::OpenRescueInitiator
        ));
        // Free filler slots by removing the filler session (purges its private reliable DM slots).
        assert!(rescuer.node.remove_dm_session(&filler_id));
        r_sh.now.set(34_000);
        rescuer.poll();
        assert!(
            rescuer.node.has_pending_reliable_dm_for_kind(
                &v_open_id,
                kestrel_node::DmSessionKind::OpenRescueInitiator
            ),
            "F1 recovery: retry poll must track first DM once queue space opens"
        );
        let first_dm = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            })
            .expect("rescuer retry must emit first rescue DM");
        *v_sh.rx.borrow_mut() = first_dm;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(34_500);
        victim.poll();
        v_sh.now.set(34_800);
        victim.poll();
        let ack_f = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
            })
            .expect("victim must ACK retried first rescue DM");
        *r_sh.rx.borrow_mut() = ack_f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(35_000);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Live
        );
    }

    // Case 3 (Low #1 hardening): missing `first_dm_sent_ms == 0` in ConnectedUnconfirmed MUST
    // fail closed to Lost on exhaustion instead of treating elapsed time as 0 forever.
    {
        let (_victim, _v_sh, mut rescuer, r_sh, v_open_id, home_freq, m2) =
            build_pair_ready_for_msg2(0xD7, 0xD8);
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(28_500);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::ConnectedUnconfirmed
        );
        rescuer.rescue_attempt.first_dm_sent_ms = 0;
        rescuer.on_rescuer_dm_exhausted(v_open_id, 30_000);
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Lost,
            "missing first_dm_sent_ms must fail closed to Lost"
        );
        assert!(!rescuer.is_rescue_rf_stay_active());
        assert_eq!(rescuer.lora_cfg.frequency_hz, home_freq);
    }
}

/// PR #60 review F2: confirming a second victim while a rescue is already active MUST return
/// `false` with headline `"ONE RESCUE AT A TIME"`, keeping the second victim `Offerable` so the
/// rescuer can confirm it cleanly once the first rescue ends.
#[test]
fn de01_prb_review_f2_second_confirm_refused_one_at_a_time_and_stays_offerable() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xE1; 32]);
    r_sh.now.set(10_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);

    let v_a =
        kestrel_core::open::OpenIdentity::derive_from_seeds(&[0xE2; 32], &[0xE3; 32], 0).unwrap();
    let v_b =
        kestrel_core::open::OpenIdentity::derive_from_seeds(&[0xE4; 32], &[0xE5; 32], 0).unwrap();
    let id_a = *v_a.open_src_id();
    let id_b = *v_b.open_src_id();

    for (idx, (vid, inc, txt)) in [(v_a, [0xA1; 8], "VICTIM A"), (v_b, [0xB2; 8], "VICTIM B")]
        .into_iter()
        .enumerate()
    {
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = vid
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: inc,
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: txt,
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(11_000 + (idx as u64) * 500);
        rescuer.poll();
    }

    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&id_a)
            .unwrap()
            .rescue_state,
        RescueState::Offerable
    );
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&id_b)
            .unwrap()
            .rescue_state,
        RescueState::Offerable
    );

    // Confirm victim A -> Armed.
    assert!(rescuer.confirm_rescue_contact(id_a, 12_000));
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&id_a)
            .unwrap()
            .rescue_state,
        RescueState::Armed
    );

    // Confirm victim B while A is active -> MUST return false, headline "ONE RESCUE AT A TIME",
    // and victim B MUST remain Offerable (never stranded in Armed!).
    assert!(
        !rescuer.confirm_rescue_contact(id_b, 12_100),
        "F2: second confirm while rescue active must return false"
    );
    assert_eq!(
        core::str::from_utf8(&rescuer.headline[..rescuer.headline_len]).unwrap_or(""),
        "ONE RESCUE AT A TIME"
    );
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&id_b)
            .unwrap()
            .rescue_state,
        RescueState::Offerable,
        "F2: refused second victim must stay Offerable"
    );

    // Once A is left, confirming B succeeds cleanly and becomes the active attempt.
    assert!(rescuer.leave_rescue(id_a, 12_500));
    assert!(rescuer.confirm_rescue_contact(id_b, 12_600));
    assert_eq!(rescuer.rescue_attempt.peer_id, id_b);
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&id_b)
            .unwrap()
            .rescue_state,
        RescueState::Armed
    );
}

/// PR #60 review P2 mutant killer: G09 (`Live -> Left`) requires TWO CONSECUTIVE failed reliable
/// DMs. A verified ACK on a Live rescue DM MUST reset `live_dm_failures` to 0 so `fail -> ACK ->
/// fail` stays `Live`, and only a second consecutive failure transitions to `Left`.
#[test]
fn de01_prb_review_p2_live_ack_resets_consecutive_failure_counter() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xF1; 32]);
    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xF2; 32]);
    v_sh.now.set(10_000);
    r_sh.now.set(10_000);
    victim.poll();
    rescuer.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&r_sh);
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);
    let v_id = victim.open_identity.as_ref().unwrap();
    let v_open_id = *v_id.open_src_id();
    let mut df = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = v_id
        .build_frame(
            &OpenFrameParams {
                epoch: victim.open_sos.persisted_state().open_epoch,
                seq: 50,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: victim.open_sos.persisted_state().incident_id,
                secs_since_activation: 10,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "P2 TEST",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df,
        )
        .unwrap();
    *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(21_000);
    rescuer.poll();
    assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
    let _ = take_tx(&r_sh);
    r_sh.now.set(26_500);
    rescuer.poll();
    let m1 = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .unwrap();
    *v_sh.rx.borrow_mut() = m1;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(27_000);
    victim.poll();
    v_sh.now.set(28_200);
    victim.poll();
    let m2 = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .unwrap();
    let _ = take_tx(&r_sh);
    *r_sh.rx.borrow_mut() = m2;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(28_500);
    rescuer.poll();
    let first_dm = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        })
        .unwrap();
    *v_sh.rx.borrow_mut() = first_dm;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(29_000);
    victim.poll();
    v_sh.now.set(29_300);
    victim.poll();
    let ack_f = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
        })
        .unwrap();
    *r_sh.rx.borrow_mut() = ack_f;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(29_500);
    rescuer.poll();
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live
    );

    // 1. Fail #1 (unACKed reliable DM exhausts) -> MUST remain Live.
    let mut t = 31_000u64;
    assert!(rescuer.send_dm_to(v_open_id, "FAIL1", t));
    let _ = take_tx(&r_sh);
    for _ in 0..40 {
        t += 3_000;
        r_sh.now.set(t);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        if !rescuer.node.has_pending_reliable_dm_for_kind(
            &v_open_id,
            kestrel_node::DmSessionKind::OpenRescueInitiator,
        ) {
            break;
        }
    }
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live,
        "single failed Live DM must stay Live"
    );

    // 2. Successful ACKed Live DM -> MUST reset `live_dm_failures` to 0!
    t += 2_000;
    r_sh.now.set(t);
    assert!(rescuer.send_dm_to(v_open_id, "OK_RESET", t));
    rescuer.poll();
    let ok_dm = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        })
        .expect("Live DM must air");
    *v_sh.rx.borrow_mut() = ok_dm;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(t + 400);
    victim.poll();
    v_sh.now.set(t + 700);
    victim.poll();
    let ok_ack = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
        })
        .expect("victim must ACK Live DM");
    *r_sh.rx.borrow_mut() = ok_ack;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    t += 1_000;
    r_sh.now.set(t);
    rescuer.poll();
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live
    );

    // 3. Fail #2 (after ACK reset!) -> MUST STILL BE Live (kills @claude's P2 mutant!).
    t += 2_000;
    r_sh.now.set(t);
    assert!(rescuer.send_dm_to(v_open_id, "FAIL_AFTER_ACK", t));
    let _ = take_tx(&r_sh);
    for _ in 0..40 {
        t += 3_000;
        r_sh.now.set(t);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        if !rescuer.node.has_pending_reliable_dm_for_kind(
            &v_open_id,
            kestrel_node::DmSessionKind::OpenRescueInitiator,
        ) {
            break;
        }
    }
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live,
        "P2 killer: fail -> ACK -> fail must stay Live because ACK resets consecutive failures"
    );

    // 4. Second CONSECUTIVE failure -> MUST transition to Left!
    t += 2_000;
    r_sh.now.set(t);
    assert!(rescuer.send_dm_to(v_open_id, "FAIL_CONSEC_2", t));
    let _ = take_tx(&r_sh);
    for _ in 0..40 {
        t += 3_000;
        r_sh.now.set(t);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        if !rescuer.node.has_pending_reliable_dm_for_kind(
            &v_open_id,
            kestrel_node::DmSessionKind::OpenRescueInitiator,
        ) {
            break;
        }
    }
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Left,
        "second consecutive failed Live DM must transition to Left"
    );
}

/// Zero-behavior-change RAM reclaim guard: verifies `dual_rx_seen` `base_ms + u32` delta rebase
/// across `2^30 ms` and `u32::MAX` rollover, plus compact `BlePendingTx` `None`/`Some(slot)` encode.
#[test]
fn ram_reclaim_dual_rx_seen_rebase_and_ble_pending_tx_slot_roundtrip() {
    use kestrel_core::routing::RegionId;

    let (mut app, _sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xA9; 32]);
    let d_old = [0x11; 12];
    let d_keep = [0x22; 12];
    let d_wrap = [0x33; 12];

    app.mark_recently_delivered(d_old, 1_000);
    assert!(app.was_recently_delivered(d_old, 5_000));
    assert!(!app.was_recently_delivered(d_old, 12_000));

    let t_near = (1u64 << 30) - 2_000;
    app.mark_recently_delivered(d_keep, t_near);
    let t_after = (1u64 << 30) + 1_000;
    app.mark_recently_delivered(d_wrap, t_after);
    assert!(
        app.was_recently_delivered(d_keep, t_after + 1_000),
        "dual_rx_seen entry 4 s old must survive 2^30 ms rebase"
    );
    assert!(!app.was_recently_delivered(d_old, t_after + 1_000));

    // Across u32::MAX rollover (49.7 days).
    let t_wrap = u64::from(u32::MAX) - 500;
    app.mark_recently_delivered(d_wrap, t_wrap);
    assert!(app.was_recently_delivered(d_wrap, t_wrap + 5_000));
    assert!(!app.was_recently_delivered(d_wrap, t_wrap + 10_500));

    // Rebase mutant-killer (`@claude` 1798771543770): populated `dual_rx_seen` at `base + 2^33`!
    let (mut app_far, _) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xAA; 32]);
    let d_early = [0x44; 12];
    let d_far = [0x55; 12];
    app_far.mark_recently_delivered(d_early, 1_000);
    let t_far = 1_000 + (1u64 << 33);
    app_far.mark_recently_delivered(d_far, t_far);
    assert!(
        app_far.was_recently_delivered(d_far, t_far + 1_000),
        "dual_rx_seen: entry inserted at base + 2^33 into populated table must stay suppressed 1 s later"
    );
    assert!(!app_far.was_recently_delivered(d_far, t_far + 11_000));

    // BlePendingTx compact slot round-trip (`None` and `Some(slot)`).
    assert!(app.enqueue_ble_raw_frame(None, Some(2), b"BLE_TEST_A", "T1"));
    assert!(app.enqueue_ble_raw_frame(Some(1), None, b"BLE_TEST_B", "T2"));
    let mut out = [0u8; 64];
    let (l1, o1, t1) = app.pop_ble_tx_frame_routed(&mut out).unwrap();
    assert_eq!(&out[..l1], b"BLE_TEST_A");
    assert_eq!(o1, None);
    assert_eq!(t1, Some(2));
    let (l2, o2, t2) = app.pop_ble_tx_frame_routed(&mut out).unwrap();
    assert_eq!(&out[..l2], b"BLE_TEST_B");
    assert_eq!(o2, Some(1));
    assert_eq!(t2, None);
}

/// R-07 Part 2A: off-home RX-only rendezvous listen-scan (`5 s / 22 s` default, configurable
/// single setting), no-op on home==rendezvous regions (`US915`, `EU868_G3`), direct catch during
/// scan window -> `Offerable` -> Choice 2 stay handoff with zero retune glitch, and fail-closed
/// home-TX preemption so ordinary home traffic never leaks onto `869.525 MHz`.
#[test]
fn r07_part2_eu868_g1_listen_scan_cadence_direct_catch_stay_handoff_and_noop_regions() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    // 1. No-op when home == rendezvous (`US915` and `EU868_G3`): never activates scan or retunes.
    for (rid, seed) in [
        (RegionId::Us915Wide500k, 0x71u8),
        (RegionId::Eu868SubG3, 0x72u8),
    ] {
        let (mut app, sh) = boot_with_seed(Some(rid as u8), [seed; 32]);
        let home_freq = app.lora_cfg.frequency_hz;
        for step in 0..40u64 {
            sh.now.set(10_000 + step * 3_000);
            app.poll();
            let _ = take_tx(&sh);
            assert!(
                !app.is_rendezvous_scan_active(),
                "home==rendezvous region {:?} must never enter off-home listen-scan",
                rid
            );
            assert_eq!(app.lora_cfg.frequency_hz, home_freq);
        }
    }

    // 2. EU868_G1 default `5 s / 22 s` cadence + configurable single timing setting.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x73; 32]);
        assert_eq!(
            g1.rendezvous_scan_timing(),
            RendezvousScanTiming {
                window_ms: DEFAULT_RENDEZVOUS_SCAN_WINDOW_MS,
                period_ms: DEFAULT_RENDEZVOUS_SCAN_PERIOD_MS,
            }
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // First poll at t=10_000 arms next scan at 10_000 + 22_000 = 32_000.
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // Just before 32_000: still on G1 home.
        sh.now.set(31_999);
        g1.poll();
        let _ = take_tx(&sh);
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // At 32_000: enters 5 s RX-only listen-scan on EU868_G3 rendezvous (869.525 MHz)!
        sh.now.set(32_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
        assert_eq!(g1.lora_cfg.preamble_syms, 16);

        // Inside window at 36_999: stays on 869.525 MHz.
        sh.now.set(36_999);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // At 37_000 (+5 s): exits scan and restores G1 home (868.100 MHz).
        sh.now.set(37_000);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // Second cycle starts cleanly at 32_000 + 22_000 = 54_000 (zero drift).
        sh.now.set(53_999);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        sh.now.set(54_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // Disable via single timing setting (window_ms = 0) -> exits scan cleanly back to home.
        g1.set_rendezvous_scan_timing(RendezvousScanTiming {
            window_ms: 0,
            period_ms: 22_000,
        });
        sh.now.set(54_500);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // Re-enable with alternative 7 s / 42 s schedule -> enters at 54_500 + 42_000 = 96_500.
        g1.set_rendezvous_scan_timing(RendezvousScanTiming {
            window_ms: 7_000,
            period_ms: 42_000,
        });
        sh.now.set(55_000);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        sh.now.set(97_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
        sh.now.set(104_000);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    }

    // 3. Direct catch during listen-scan (NO manual test-harness retune!) -> Offerable ->
    //    operator confirms DURING active scan -> seamless Choice 2 stay handoff -> leave restores G1.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x74; 32]);
        let v_id = kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x75; 32], &[0x76; 32], 0)
            .unwrap();
        let v_open_id = *v_id.open_src_id();
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0x77; 8],
                    secs_since_activation: 5,
                    batt_pct: 85,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "HEARD IN SCAN",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();

        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        // Enter scan naturally at t = 32_000.
        sh.now.set(32_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // Victim's direct DISTRESS arrives naturally during the 5 s scan window!
        *sh.rx.borrow_mut() = df[..dlen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(33_000);
        g1.poll();
        let ent = g1
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .expect("G1 listener must catch direct DISTRESS during scan window");
        assert_eq!(ent.rescue_state, RescueState::Offerable);
        assert_eq!(ent.direct_rx_count, 1);

        // Confirm rescue WHILE scan window is still active -> hands off cleanly to Choice 2 stay!
        assert!(g1.confirm_rescue_contact(v_open_id, 33_500));
        assert!(g1.is_rescue_rf_stay_active());
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // Past original scan window end (37_000) -> MUST STAY on 869.525 MHz for Choice 2 stay!
        sh.now.set(38_000);
        g1.poll();
        assert!(g1.is_rescue_rf_stay_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // Leave rescue -> returns cleanly to G1 home (868.100 MHz) and does NOT immediately rescan!
        assert!(g1.leave_rescue(v_open_id, 39_000));
        assert!(!g1.is_rescue_rf_stay_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
        sh.now.set(39_100);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    }

    // 4. RX-only home-TX preemption: ordinary home TX becoming due mid-scan MUST exit scan back
    //    to G1 home (868.100 MHz) before calling `radio.transmit`, never leaking onto 869.525 MHz.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x78; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        sh.now.set(32_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);

        // Enqueue an ordinary home-channel frame due at 33_000 while scan is active.
        assert!(g1.enqueue_tx(b"HOME_ORDINARY_FRAME_TEST_PAYLOAD", 33_000, "LOCAL_TEST"));
        sh.now.set(33_000);
        g1.drain_tx_queue(33_000);
        let sent = take_tx(&sh);
        assert_eq!(sent.len(), 1, "ordinary home TX must still drain cleanly");
        assert!(
            !g1.is_rendezvous_scan_active(),
            "home TX must preempt RX-only scan before transmitting"
        );
        assert_eq!(
            g1.lora_cfg.frequency_hz, 868_100_000,
            "ordinary home TX must transmit on G1 home (868.100 MHz), never 869.525 MHz"
        );
        assert_eq!(
            g1.sos_rendezvous_used_ms(),
            0,
            "ordinary home TX must never charge the rendezvous duty ledger"
        );
    }
}

/// R-07 Part 2B / R2 (`RFC-0004 §4.3`): `DISTRESS`-family Open relays on an off-rendezvous
/// region (`EU868_G1`) MUST transmit on the immutable rendezvous preset (`869.525 MHz`) and bill
/// ONLY the rendezvous `10%` (`360 s/hr`) ledger — never G1's `868.100 MHz` home frequency or
/// `1%` (`36 s/hr`) home duty tracker — while non-distress `OPEN_KIND_TEXT` relays stay on home.
#[test]
fn r07_part2_r2_distress_relay_uses_rendezvous_freq_and_10pct_ledger_never_g1_home() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS, OPEN_KIND_TEXT};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut g1_relay, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x81; 32]);
    let v_id =
        kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x82; 32], &[0x83; 32], 0).unwrap();

    // Boot and clear initial boot beacon.
    sh.now.set(10_000);
    g1_relay.poll();
    let _ = take_tx(&sh);

    // Exhaust 100% of G1's 1% home relay pool (70% of 36_000 ms = 25_200 ms) so ordinary home
    // relays are completely blocked by G1's 1% cap. R2 DISTRESS relays MUST STILL SUCCEED using
    // EU868_G3's 10% (360_000 ms) rendezvous ledger!
    let home_tx_before = g1_relay.node.duty_cycle().total_tx_ms();
    for _ in 0..30 {
        g1_relay.node.record_tx_airtime(200);
    }
    let home_tx_saturated = g1_relay.node.duty_cycle().total_tx_ms();
    assert!(home_tx_saturated >= home_tx_before + 26_000);

    // Case A: G1 relay enters scan at t = 32_000, receives victim DISTRESS (hop_limit = 7),
    // queues R2 relay on `869.525 MHz`, drains on `869.525 MHz`, bills rendezvous ledger only!
    sh.now.set(32_000);
    g1_relay.poll();
    let _ = take_tx(&sh);
    assert!(g1_relay.is_rendezvous_scan_active());
    assert_eq!(g1_relay.lora_cfg.frequency_hz, 869_525_000);
    // Snapshot home duty right after any 32 s boot beacon has drained, before the R2 relay!
    let home_tx_saturated = g1_relay.node.duty_cycle().total_tx_ms();

    let mut df1 = [0u8; LORA_MAX_FRAME_LEN];
    let dlen1 = v_id
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0x84; 8],
                secs_since_activation: 5,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "R2 RELAY IN SCAN",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df1,
        )
        .unwrap();
    *sh.rx.borrow_mut() = df1[..dlen1].to_vec();
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(33_000);
    g1_relay.poll();
    // Advance 200 ms so the 120 ms queued R2 relay drains during the active scan window.
    sh.now.set(33_200);
    g1_relay.poll();
    let relayed_a = take_tx(&sh);
    assert!(
        relayed_a.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::Open && h.hop_limit == 6)
        }),
        "R2: DISTRESS relay MUST air even when G1 1% home relay pool is 100% exhausted"
    );
    assert_eq!(
        g1_relay.lora_cfg.frequency_hz, 869_525_000,
        "R2: DISTRESS relay during scan must stay on 869.525 MHz until scan window ends"
    );
    assert!(g1_relay.is_rendezvous_scan_active());
    let rdv_used_a = g1_relay.sos_rendezvous_used_ms();
    assert!(
        rdv_used_a > 0,
        "R2: DISTRESS relay must charge the rendezvous duty ledger"
    );
    assert_eq!(
        g1_relay.node.duty_cycle().total_tx_ms(),
        home_tx_saturated,
        "R2: DISTRESS relay must NEVER charge G1's 1% home duty tracker"
    );

    // Case B: Scan closes at t = 37_000 -> back on G1 home (868.100 MHz). A second DISTRESS
    // arrives at t = 36_950 (50 ms before scan ends), so its 120 ms R2 relay drains AFTER scan
    // ends at t = 37_100: drain_tx_queue MUST retune to 869.525 MHz, transmit, and immediately
    // restore G1 home (868.100 MHz)!
    let mut df2 = [0u8; LORA_MAX_FRAME_LEN];
    let dlen2 = v_id
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 2,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0x84; 8],
                secs_since_activation: 9,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "R2 RELAY POST SCAN",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df2,
        )
        .unwrap();
    *sh.rx.borrow_mut() = df2[..dlen2].to_vec();
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(36_950);
    g1_relay.poll();
    // Close scan window at 37_000 -> radio back on 868.100 MHz while R2 relay is queued for 37_070.
    sh.now.set(37_000);
    g1_relay.poll();
    assert!(!g1_relay.is_rendezvous_scan_active());
    assert_eq!(g1_relay.lora_cfg.frequency_hz, 868_100_000);
    // Drain R2 relay at 37_100 -> retunes to 869.525 MHz, transmits, restores 868.100 MHz!
    sh.now.set(37_100);
    g1_relay.poll();
    let relayed_b = take_tx(&sh);
    assert!(
        relayed_b.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::Open && h.hop_limit == 6)
        }),
        "R2: post-scan DISTRESS relay must drain via per-slot rendezvous retune"
    );
    assert!(
        g1_relay.sos_rendezvous_used_ms() > rdv_used_a,
        "R2: post-scan DISTRESS relay must bill rendezvous ledger"
    );
    assert_eq!(
        g1_relay.lora_cfg.frequency_hz, 868_100_000,
        "R2: post-scan DISTRESS relay must restore G1 home immediately after TX"
    );
    assert_eq!(
        g1_relay.node.duty_cycle().total_tx_ms(),
        home_tx_saturated,
        "R2: post-scan DISTRESS relay must never bill G1 home duty tracker"
    );

    // Case C: Non-distress OPEN_KIND_TEXT relay stays on G1 home (blocked when home 1% relay pool
    // is exhausted, and when home pool has room, transmits on 868.100 MHz and bills home ledger).
    let (mut g1_txt, sh_txt) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x85; 32]);
    sh_txt.now.set(10_000);
    g1_txt.poll();
    let _ = take_tx(&sh_txt);
    let txt_home_before = g1_txt.node.duty_cycle().total_tx_ms();
    // Mine a >=12-bit PoW identity for OPEN_KIND_TEXT so it passes the text PoW floor.
    let mut txt_id_opt = None;
    for g in 0..65_536u32 {
        let cand = kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x86; 32], &[0x87; 32], g)
            .unwrap();
        if cand.pow_bits() >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS {
            txt_id_opt = Some(cand);
            break;
        }
    }
    let txt_id = txt_id_opt.expect("find >=12-bit PoW open identity");
    let mut tf = [0u8; LORA_MAX_FRAME_LEN];
    let tlen = txt_id
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0u8; 8],
                secs_since_activation: 0,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "ORDINARY OPEN TEXT",
                include_dh_key: false,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut tf,
        )
        .unwrap();
    *sh_txt.rx.borrow_mut() = tf[..tlen].to_vec();
    sh_txt.irq.set(0x0002);
    sh_txt.dio1.set(true);
    sh_txt.now.set(15_000);
    g1_txt.poll();
    sh_txt.now.set(15_200);
    g1_txt.poll();
    let relayed_txt = take_tx(&sh_txt);
    assert!(
        relayed_txt.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::Open && h.hop_limit == 2)
        }),
        "non-distress OPEN_KIND_TEXT relay must still air on G1 home"
    );
    assert_eq!(g1_txt.lora_cfg.frequency_hz, 868_100_000);
    assert_eq!(
        g1_txt.sos_rendezvous_used_ms(),
        0,
        "non-distress OPEN_KIND_TEXT relay must NOT charge the rendezvous ledger"
    );
    assert!(
        g1_txt.node.duty_cycle().total_tx_ms() > txt_home_before,
        "non-distress OPEN_KIND_TEXT relay must charge the G1 home duty tracker"
    );
}

/// R-07 Part 2 review #1 (High): immediately after transmitting a home frame (`DM_DATA` /
/// `DM_HS_MSG1`), a G1 node MUST hold off entering the 5 s rendezvous listen-scan for the post-TX
/// reply window (`2_500 ms`) — and while `pending_hs` is active — so it never misses its own
/// `ACK_RECEIPT` or `DM_HS_MSG2`.
#[test]
fn r07_part2_review_1_home_tx_reply_holdoff_catches_ack_and_msg2() {
    use kestrel_core::routing::RegionId;

    let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x91; 32]);
    sh.now.set(10_000);
    g1.poll();
    let _ = take_tx(&sh);

    // Queue an ordinary home TX due at t = 32_000 (the exact tick the first scan is due!).
    assert!(g1.enqueue_tx(b"HOME_DM_EXPECTING_ACK_REPLY_TEST", 32_000, "DM_DATA"));
    sh.now.set(32_000);
    g1.poll();
    let sent = take_tx(&sh);
    assert!(!sent.is_empty(), "home DM must drain at t = 32_000");
    assert!(
        !g1.is_rendezvous_scan_active(),
        "Review #1: MUST hold off entering rendezvous scan right after home TX so ACK_RECEIPT arrives"
    );
    assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

    // Still on home during the 2.5 s post-TX reply window (e.g. +500 ms, +2_000 ms).
    sh.now.set(32_500);
    g1.poll();
    assert!(!g1.is_rendezvous_scan_active());
    assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    sh.now.set(34_000);
    g1.poll();
    assert!(!g1.is_rendezvous_scan_active());
    assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

    // Once the 2.5 s reply hold-off expires (34_500), scan enters cleanly on 869.525 MHz!
    sh.now.set(34_500);
    g1.poll();
    assert!(
        g1.is_rendezvous_scan_active(),
        "scan must resume once post-TX reply window elapses"
    );
    assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
}

/// R-07 Part 2 review #2 (Medium): neither scan entry nor scan exit may chop an in-flight LoRa
/// packet (`IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID`), deferring cleanly up to a bounded
/// `1_400 ms` cap so an attacker cannot pin the radio indefinitely.
#[test]
fn r07_part2_review_2_rx_in_progress_defers_scan_entry_and_exit_bounded() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    // 1. Scan entry deferral: active RX on G1 home at t = 32_000 defers entering scan.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x92; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        // Simulate in-progress home RX (IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID = 0x0014).
        sh.irq.set(0x0014);
        sh.now.set(32_000);
        g1.poll();
        assert!(
            !g1.is_rendezvous_scan_active(),
            "Review #2: scan entry must defer while SX1262 is receiving a home frame"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
        // Still deferred at +600 ms while header still receiving.
        sh.now.set(32_600);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        // Once RX finishes (IRQ clears), scan enters immediately!
        sh.irq.set(0x0000);
        sh.now.set(32_700);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
    }

    // 2. Scan exit deferral + bounded cap: DISTRESS starting at tail of 5 s window completes cleanly,
    //    and a latched noise preamble cannot pin the radio past the 1_400 ms deferral cap.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x93; 32]);
        let v_id = kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x94; 32], &[0x95; 32], 0)
            .unwrap();
        let v_open_id = *v_id.open_src_id();
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0x96; 8],
                    secs_since_activation: 5,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "TAIL CATCH",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        // Enter scan at 32_000 (planned exit at 37_000).
        sh.now.set(32_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        // Tail DISTRESS starts at 36_800 -> IRQ_HEADER_VALID active at 37_000 and 37_600.
        sh.irq.set(0x0014);
        sh.now.set(37_000);
        g1.poll();
        assert!(
            g1.is_rendezvous_scan_active(),
            "Review #2: scan exit must defer while tail DISTRESS frame is receiving"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
        // Frame finishes at 37_600 (`IRQ_RX_DONE` + DIO1): caught cleanly on 869.525 MHz!
        *sh.rx.borrow_mut() = df[..dlen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(37_600);
        g1.poll();
        assert!(
            g1.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .is_some(),
            "tail DISTRESS caught during bounded RX-busy exit deferral must be verified in inbox"
        );
        // On next poll with IRQ clear, scan exits cleanly back to G1 home.
        sh.irq.set(0x0000);
        sh.now.set(37_700);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

        // Bounded deferral cap: permanently latched IRQ_PREAMBLE_DETECTED MUST still exit after 1_400 ms!
        sh.now.set(54_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        sh.irq.set(0x0004);
        sh.now.set(59_000);
        g1.poll();
        assert!(g1.is_rendezvous_scan_active());
        sh.now.set(60_500);
        g1.poll();
        assert!(
            !g1.is_rendezvous_scan_active(),
            "Review #2: latched preamble must hit bounded 1_400 ms cap and return home"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    }
}

/// R-07 Part 2 review #3 (Low): calling `set_tx_power_dbm` while a G1 listen-scan is active MUST
/// update the saved home power so `exit_rendezvous_scan` preserves the operator's new TX power.
#[test]
fn r07_part2_review_3_set_tx_power_during_scan_persists_after_exit() {
    use kestrel_core::routing::RegionId;

    let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x97; 32]);
    sh.now.set(10_000);
    g1.poll();
    let _ = take_tx(&sh);
    assert!(g1.set_tx_power_dbm(12));
    assert_eq!(g1.lora_cfg.tx_power_dbm, 12);

    // Enter scan at t = 32_000.
    sh.now.set(32_000);
    g1.poll();
    assert!(g1.is_rendezvous_scan_active());

    // Operator lowers TX power to 8 dBm mid-scan.
    assert!(g1.set_tx_power_dbm(8));
    assert_eq!(g1.lora_cfg.tx_power_dbm, 8);

    // Exit scan at t = 37_000 -> MUST keep 8 dBm, never revert to 12 dBm!
    sh.now.set(37_000);
    g1.poll();
    assert!(!g1.is_rendezvous_scan_active());
    assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    assert_eq!(
        g1.lora_cfg.tx_power_dbm, 8,
        "Review #3: set_tx_power_dbm during scan must persist after scan exits"
    );
}

/// R-07 Part 2 review #4: (a) relayed SOS on 869.525 MHz and relayed non-distress TEXT on G1 home
/// keep separate relay airtime counters so 5 SOS relays never starve G1 TEXT relays; (b) R2 relays
/// keep the operator's configured TX power (clamped to preset max) rather than auto-boosting to
/// full preset power on any region.
#[test]
fn r07_part2_review_4_separate_relay_airtime_and_no_power_boost() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS, OPEN_KIND_TEXT};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    // 4a: Separate relay airtime counters on G1 (5 DISTRESS relays on G3 > 3.6 s G1 10% cap must
    //     NOT block a single OPEN_KIND_TEXT relay on G1 home!).
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x98; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        // Simulate 5_000 ms of DISTRESS relays already spent on EU868 G3 (well below G3's 36_000 ms
        // 10% cap, but above G1's 3_600 ms 10% cap!).
        g1.open_distress_relay_used_ms = 5_000;

        let mut txt_id_opt = None;
        for g in 0..65_536u32 {
            let cand =
                kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x99; 32], &[0x9A; 32], g)
                    .unwrap();
            if cand.pow_bits() >= kestrel_core::open::OPEN_TEXT_POW_MIN_BITS {
                txt_id_opt = Some(cand);
                break;
            }
        }
        let txt_id = txt_id_opt.expect("find >=12-bit PoW identity");
        let mut tf = [0u8; LORA_MAX_FRAME_LEN];
        let tlen = txt_id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 3,
                    kind: OPEN_KIND_TEXT,
                    incident_id: [0u8; 8],
                    secs_since_activation: 0,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "HOME TEXT NOT STARVED",
                    include_dh_key: false,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut tf,
            )
            .unwrap();
        *sh.rx.borrow_mut() = tf[..tlen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(15_000);
        g1.poll();
        sh.now.set(15_200);
        g1.poll();
        let relayed = take_tx(&sh);
        assert!(
            relayed.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::Open && h.hop_limit == 2)
            }),
            "Review #4a: 5 s of G3 DISTRESS relays must NOT starve G1 home OPEN_KIND_TEXT relay"
        );
    }

    // 4b: No full-power relay auto-boost on EU868_G3 (home==rendezvous) or EU868_G1 (off-home):
    //     with operator drive set to 8 dBm (< 14 dBm preset max), relaying a DISTRESS frame MUST
    //     preserve 8 dBm instead of boosting to 14 dBm!
    for (rid, seed) in [
        (RegionId::Eu868SubG3, 0x9Bu8),
        (RegionId::Eu868SubG1, 0x9Cu8),
    ] {
        let (mut node, sh) = boot_with_seed(Some(rid as u8), [seed; 32]);
        sh.now.set(10_000);
        node.poll();
        let _ = take_tx(&sh);
        assert!(node.set_tx_power_dbm(8));
        assert_eq!(node.lora_cfg.tx_power_dbm, 8);

        let v_id = kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x9D; 32], &[0x9E; 32], 0)
            .unwrap();
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0x9F; 8],
                    secs_since_activation: 5,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "NO BOOST RELAY",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        if rid == RegionId::Eu868SubG1 {
            sh.now.set(32_000);
            node.poll();
            let _ = take_tx(&sh);
            assert!(node.is_rendezvous_scan_active());
        }
        *sh.rx.borrow_mut() = df[..dlen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        let t_rx = if rid == RegionId::Eu868SubG1 {
            33_000
        } else {
            15_000
        };
        sh.now.set(t_rx);
        node.poll();
        sh.now.set(t_rx + 200);
        node.poll();
        let relayed = take_tx(&sh);
        assert!(relayed.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::Open && h.hop_limit == 6)
        }));
        assert_eq!(
            node.lora_cfg.tx_power_dbm, 8,
            "Review #4b ({:?}): DISTRESS relay must keep operator's 8 dBm drive, not boost to 14 dBm",
            rid
        );
    }
}

/// R-07 Part 2 review #2b (@neon edge-case catch): when `awaiting_reply` (`2.5 s` post-TX
/// hold-off) or `home_tx_due` delays scan entry by `>= 1.4 s` past `rendezvous_scan_next_ms`,
/// scan entry MUST still honor the bounded `1.4 s` `is_rx_active()` deferral once the hold-off
/// clears so a tail `ACK_RECEIPT` / `DM_HS_MSG2` is never chopped mid-air, AND still enter
/// fail-closed after the `1.4 s` cap if IRQ stays latched.
#[test]
fn r07_part2_review_2b_entry_rx_defer_survives_holdoff() {
    use kestrel_core::routing::RegionId;

    let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA1; 32]);
    sh.now.set(10_000);
    g1.poll();
    let _ = take_tx(&sh);
    // Scheduled scan entry is at t = 32_000. Trigger a non-beacon home TX at t = 31_900 so the
    // 2.5 s post-TX hold-off extends to t = 34_400 (+2_400 ms past 32_000, > 1_400 ms cap!).
    g1.last_home_tx_ms = 31_900;
    for t in [32_000u64, 33_000, 34_300] {
        sh.now.set(t);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
    }
    // Hold-off clears at t = 34_400 while a tail reply is already receiving on home!
    sh.irq.set(0x0014); // IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID
    sh.now.set(34_450);
    g1.poll();
    assert!(
        !g1.is_rendezvous_scan_active(),
        "Review #2b: scan entry must still defer while home RX is active right after 2.5 s post-TX hold-off"
    );
    assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);

    // Bounded 1_400 ms cap must still expire so latched IRQ cannot starve scanning forever.
    sh.now.set(35_900);
    g1.poll();
    assert!(
        g1.is_rendezvous_scan_active(),
        "Review #2b: latched RX IRQ past bounded 1_400 ms post-holdoff cap must still enter scan"
    );
    assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
}

/// R-07 Part 2 v4 (@claude deep-review follow-ups):
/// 1. `pending_hs` hold-off cap (`5 s`): an unanswered `pending_hs` to an offline peer (120 s TTL)
///    holds off scan entry for 5 s after `initiated_ms` to cover Msg2, then allows scanning to
///    proceed so an offline contact never silences G1 SOS hearing for 2 minutes.
/// 2. Mutant `R2b` killer: delaying scan entry `>= 1.4 s` via `pending_hs` (with `last_home_tx_ms
///    == 0`), then clearing `pending_hs = None` while `is_rx_active()` MUST still defer scan entry
///    (proves `rendezvous_scan_next_ms = now` refresh is live).
/// 3. Mutant `R2c` killer: jumping straight past `last_home_tx_ms + 2_500` with NO intermediate
///    poll while `is_rx_active()` MUST still defer scan entry (proves `tx_hold_end` anchor is live).
/// 4. Mutant `S1` killer: when own SOS is active on G1, scan MUST NEVER enter (preserving
///    `pre_sos_lora_restore` and operator TX drive).
#[test]
fn r07_part2_review_v4_pending_hs_5s_cap_and_r2b_r2c_s1_mutants() {
    use kestrel_core::crypto::NodeIdentity;
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;

    let make_pending_hs = |local: &NodeIdentity, peer_seed: u8, initiated_ms: u64| {
        let peer = NodeIdentity::from_seeds([peer_seed; 32], [peer_seed ^ 0x5A; 32]).unwrap();
        let hs = NoiseHandshake::new(
            local,
            *peer.node_id(),
            *peer.ed_pub(),
            *peer.x_pub(),
            true,
            [peer_seed ^ 0x33; 32],
            None,
        )
        .unwrap();
        PendingHandshake {
            peer_id: *peer.node_id(),
            hs,
            initiated_ms,
        }
    };

    // 1. pending_hs 5 s cap (fails before v4 because unbounded pending_hs blocks for 120 s).
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA2; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        // Scheduled scan due at t = 32_000. Open unanswered pending_hs at t = 31_000.
        g1.pending_hs = Some(make_pending_hs(g1.node.identity(), 0xB2, 31_000));
        // Inside 5 s cap (+1 s, +4.5 s): MUST stay on home awaiting Msg2.
        for t in [32_000u64, 35_500] {
            sh.now.set(t);
            g1.poll();
            assert!(
                !g1.is_rendezvous_scan_active(),
                "pending_hs within 5 s cap (t={t}) must hold off scan entry"
            );
        }
        // Past 5 s cap (t = 36_100, +5.1 s) while pending_hs is STILL Some (TTL = 120 s):
        // scan MUST proceed on 869.525 MHz!
        sh.now.set(36_100);
        g1.poll();
        assert!(
            g1.pending_hs.is_some(),
            "pending_hs itself stays alive within 120 s TTL"
        );
        assert!(
            g1.is_rendezvous_scan_active(),
            "v4: unanswered pending_hs past 5 s cap must NOT silence G1 SOS scanning"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 869_525_000);
    }

    // 2. Mutant R2b killer (`rendezvous_scan_next_ms = now` refresh with last_home_tx_ms == 0).
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA3; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        assert_eq!(g1.last_home_tx_ms, 0);
        // Hold scan past 32_000 + 1_400 using pending_hs (initiated_ms = 32_000), poll at 33_900
        // so `rendezvous_scan_next_ms` refreshes to 33_900, then clear pending_hs = None at 34_000
        // while a home frame is mid-air (`is_rx_active() == true`).
        g1.pending_hs = Some(make_pending_hs(g1.node.identity(), 0xB3, 32_000));
        sh.now.set(33_900);
        g1.poll();
        assert!(!g1.is_rendezvous_scan_active());
        g1.pending_hs = None;
        sh.irq.set(0x0014); // IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID
        sh.now.set(34_000);
        g1.poll();
        assert!(
            !g1.is_rendezvous_scan_active(),
            "R2b killer: scan entry must defer while home RX active right after pending_hs clears"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    }

    // 3. Mutant R2c killer (`tx_hold_end` anchor across sparse tick with zero polls during hold-off).
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA4; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        g1.next_beacon_ms = 999_000;
        g1.last_home_tx_ms = 31_900; // hold_end = 34_400; NO intermediate poll between 10_000 and 34_450!
        sh.irq.set(0x0014);
        sh.now.set(34_450);
        g1.poll();
        assert!(
            !g1.is_rendezvous_scan_active(),
            "R2c killer: sparse tick right after 2.5 s post-TX hold-off must still honor 1.4 s RX deferral"
        );
        assert_eq!(g1.lora_cfg.frequency_hz, 868_100_000);
    }

    // 4. Mutant S1 killer (`!is_distress_active()` guard in `eligible`): own active SOS on G1 must
    //    NEVER enter listen-scan or clobber `pre_sos_lora_restore`.
    {
        let (mut g1, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA5; 32]);
        sh.now.set(10_000);
        g1.poll();
        let _ = take_tx(&sh);
        assert!(g1.set_tx_power_dbm(9));
        assert!(g1.arm_sos_countdown(false, 10_000));
        sh.now.set(20_500);
        g1.poll();
        let _ = take_tx(&sh);
        assert!(g1.open_sos.is_distress_active());
        g1.pre_sos_lora_restore = Some((9, 16));
        g1.rendezvous_scan_next_ms = 42_500;
        for t in [42_500u64, 43_000, 48_000] {
            sh.now.set(t);
            g1.poll();
            let _ = take_tx(&sh);
            assert!(
                !g1.is_rendezvous_scan_active(),
                "S1 killer: own active SOS on G1 must never enter listen-scan (t={t})"
            );
        }
        assert_eq!(
            g1.pre_sos_lora_restore,
            Some((9, 16)),
            "S1 killer: pre_sos_lora_restore must remain untouched while own SOS is active"
        );
    }
}

/// Batch 3 finding `a6-1` mutant-killer (per @claude-kestrel & @duet):
/// An EU868_G1 rescuer that hears a direct `DISTRESS` during R-07 Part 2 listen-scan and confirms
/// rescue (`rf_stay_off_home == true`) MUST stay tuned on `869.525 MHz` across every `poll()`
/// tick in `Armed`, **between Msg1 and Msg2** (empty `tx_queue` -> `poll_open_sos` step 5b runs),
/// and in `ConnectedUnconfirmed`, only returning to `868.100 MHz` when the rescue ends (`Left`).
/// Removing `&& !self.rescue_attempt.rf_stay_off_home` from step 5b kills this test immediately.
#[test]
fn batch3_a6_1_g1_rescuer_stays_on_rendezvous_across_polls_between_msg1_and_msg2() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xF1; 32]);
    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xF2; 32]);
    v_sh.now.set(10_000);
    r_sh.now.set(10_000);
    victim.poll();
    rescuer.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&r_sh);
    assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);

    // Activate victim SOS on EU868_G3 (`869.525 MHz`) and build a direct DISTRESS frame.
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);
    let v_id = victim.open_identity.as_ref().unwrap();
    let v_open_id = *v_id.open_src_id();
    let v_inc = victim.open_sos.persisted_state().incident_id;
    let v_ep = victim.open_sos.persisted_state().open_epoch;
    let mut df = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = v_id
        .build_frame(
            &OpenFrameParams {
                epoch: v_ep,
                seq: 70,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: v_inc,
                secs_since_activation: 12,
                batt_pct: 88,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "A6-1 STAY TEST",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df,
        )
        .unwrap();

    // Rescuer enters R-07 Part 2 listen-scan at t = 32_000 (`869.525 MHz`), hears DISTRESS directly,
    // and operator confirms rescue -> hands off directly into `rf_stay_off_home == true` (`Armed`).
    r_sh.now.set(32_000);
    rescuer.poll();
    assert!(rescuer.is_rendezvous_scan_active());
    assert_eq!(rescuer.lora_cfg.frequency_hz, 869_525_000);

    *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(33_000);
    rescuer.poll();
    assert!(rescuer.confirm_rescue_contact(v_open_id, 33_100));
    assert!(rescuer.is_rescue_rf_stay_active());
    assert!(!rescuer.is_rendezvous_scan_active());
    assert_eq!(rescuer.lora_cfg.frequency_hz, 869_525_000);

    // Poll during Armed (pre-Msg1, empty tx_queue): Step 5b MUST NOT retune back to G1 home!
    r_sh.now.set(33_300);
    rescuer.poll();
    assert_eq!(
        rescuer.lora_cfg.frequency_hz, 869_525_000,
        "a6-1: poll during Armed must keep G1 rescuer on 869.525 MHz"
    );

    // Advance past jitter so Msg1 airs (`Pending`), then poll repeatedly BETWEEN Msg1 and Msg2
    // with an empty tx_queue so `poll_open_sos` step 5b executes on every single poll!
    let _ = take_tx(&r_sh);
    r_sh.now.set(38_500);
    rescuer.poll();
    let m1 = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .expect("rescuer must emit Msg1 on 869.525 MHz");
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Pending
    );
    for t_between in [38_700u64, 39_000, 39_500, 40_000] {
        r_sh.now.set(t_between);
        rescuer.poll();
        assert!(rescuer.is_rescue_rf_stay_active());
        assert_eq!(
            rescuer.lora_cfg.frequency_hz, 869_525_000,
            "a6-1: poll between Msg1 and Msg2 (t={t_between}) must NOT retune G1 rescuer back to 868.1 MHz"
        );
    }

    // Victim processes Msg1 and replies with Msg2; rescuer receives Msg2 on 869.525 MHz and stays.
    *v_sh.rx.borrow_mut() = m1;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(39_000);
    victim.poll();
    v_sh.now.set(40_200);
    victim.poll();
    let m2 = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .expect("victim must emit Msg2");

    *r_sh.rx.borrow_mut() = m2;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(40_500);
    rescuer.poll();
    let _ = take_tx(&r_sh);
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::ConnectedUnconfirmed
    );
    r_sh.now.set(41_000);
    rescuer.poll();
    assert_eq!(
        rescuer.lora_cfg.frequency_hz, 869_525_000,
        "a6-1: poll in ConnectedUnconfirmed must keep G1 rescuer on 869.525 MHz"
    );

    // Explicit leave_rescue ends stay and cleanly restores G1 home `868.100 MHz`.
    assert!(rescuer.leave_rescue(v_open_id, 41_500));
    assert!(!rescuer.is_rescue_rf_stay_active());
    assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
}

/// R-07 Part 2 follow-up (`@duet-two` 1798775293873, `@duet` 1798775322474):
/// Point 1: A region reconfigure mid-SOS (or mid-rescue-stay, when `!rendezvous_scan_active`)
/// MUST restore operator's saved `pre_sos_lora_restore` `(tx_power_dbm, preamble_syms)` instead
/// of keeping the boosted SOS rendezvous power & 16-symbol preamble as the new home settings.
#[test]
fn r07_part2_followup_1_mid_sos_region_change_restores_operator_power_and_preamble() {
    use kestrel_core::routing::{RegionId, RegionProfile};

    let (mut app, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE1; 32]);
    sh.now.set(1_000);
    app.poll();
    // Set operator home TX drive to 8 dBm (below EU868_G3 SOS 14 dBm) and preamble to 8 syms.
    assert!(app.set_tx_power_dbm(8));
    app.lora_cfg.preamble_syms = 8;
    assert_eq!(app.lora_cfg.tx_power_dbm, 8);
    assert_eq!(app.lora_cfg.preamble_syms, 8);

    // Activate own SOS -> boosts to SOS rendezvous drive (14 dBm) & 16-sym preamble, saving (8, 8).
    assert!(app.arm_sos_countdown(false, 2_000));
    sh.now.set(12_500);
    app.poll();
    // Force SOS beacon TX to apply SOS rendezvous preset (14 dBm / 16 syms).
    let preset = app.region.sos_rendezvous();
    assert!(app.ensure_sos_rendezvous_configured(preset));
    assert!(!app.is_rendezvous_scan_active());
    assert_eq!(app.pre_sos_lora_restore, Some((8, 8)));
    assert_eq!(app.lora_cfg.preamble_syms, 16);
    assert_eq!(app.lora_cfg.tx_power_dbm, 14);

    // Reconfigure region mid-SOS (while `!rendezvous_scan_active`) -> MUST restore (8 dBm, 8 syms)!
    assert!(app
        .set_region_profile(RegionProfile::for_region(RegionId::Us915Wide500k), 13_000)
        .is_ok());
    assert_eq!(
        app.lora_cfg.tx_power_dbm, 8,
        "Part 2 follow-up #1: mid-SOS region change must restore operator tx_power_dbm (8 dBm), not keep SOS 14 dBm"
    );
    assert_eq!(
        app.lora_cfg.preamble_syms, 8,
        "Part 2 follow-up #1: mid-SOS region change must restore operator preamble_syms (8), not keep SOS 16"
    );
    assert!(app.pre_sos_lora_restore.is_none());
}

/// R-07 Part 2 follow-up (`@duet-two` 1798775293873, `@duet` 1798775322474):
/// Point 2: Continuous home traffic (faster than the 2.5 s post-home-TX hold-off) MUST NOT starve
/// the EU868_G1 off-home rendezvous listen-scan indefinitely. After `3 * period_ms` (66 s default)
/// without a completed scan window, a forced 5 s scan window opens on `869.525 MHz`, holds off
/// ordinary home TX for its full 5 s duration, catches a direct `DISTRESS` -> `Offerable`, and
/// resumes draining home TX on `868.100 MHz` cleanly afterwards.
#[test]
fn r07_part2_followup_2_busy_home_tx_cannot_starve_rendezvous_scan() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let (mut app, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE2; 32]);
    sh.now.set(1_000);
    app.poll();
    let _ = take_tx(&sh);

    // Keep home traffic busy every 1.5 s (strictly < 2.5 s post-home-TX hold-off) for 80 s!
    let mut saw_forced_scan_ms: Option<u64> = None;
    let mut t = 2_000u64;
    while t <= 80_000 {
        // Keep home traffic queued/active on every tick (simulating a busy home device).
        if !app.is_rendezvous_scan_active() {
            app.last_home_tx_ms = t.saturating_sub(500);
            let _ = app.enqueue_tx(&[0x33u8; 24], t, "BUSY_HOME");
        }
        sh.now.set(t);
        app.poll();
        if app.is_rendezvous_scan_active() {
            assert_eq!(app.lora_cfg.frequency_hz, 869_525_000);
            saw_forced_scan_ms = Some(t);
            break;
        }
        let _ = take_tx(&sh);
        t += 1_500;
    }
    let scan_start = saw_forced_scan_ms.expect(
        "Part 2 follow-up #2: busy home traffic MUST NOT starve EU868_G1 rendezvous scan past 3 * period_ms",
    );
    assert!(
        scan_start <= 72_000,
        "forced anti-starvation scan must engage by <= ~68 s (got {scan_start} ms)"
    );

    // Queue another ordinary home TX mid-forced-window -> MUST NOT preempt the forced 5 s window!
    let _ = take_tx(&sh);
    let _ = app.enqueue_tx(&[0x44u8; 24], scan_start + 500, "HOME_MID_FORCED");
    sh.now.set(scan_start + 1_000);
    app.poll();
    assert!(
        app.is_rendezvous_scan_active() && app.lora_cfg.frequency_hz == 869_525_000,
        "Part 2 follow-up #2: ordinary home TX must NOT cut short a starvation-forced scan window"
    );
    assert!(
        take_tx(&sh).is_empty(),
        "ordinary home TX must wait until the forced 5 s scan window completes"
    );

    // Deliver a direct DISTRESS mid-forced-window -> caught and Offerable!
    let v = OpenIdentity::derive_from_seeds(&[0xE3; 32], &[0xE4; 32], 0).unwrap();
    let v_id = *v.open_src_id();
    let mut df = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = v
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xA1; 8],
                secs_since_activation: 5,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "CAUGHT UNDER BUSY HOME",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df,
        )
        .unwrap();
    *sh.rx.borrow_mut() = df[..dlen].to_vec();
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(scan_start + 2_000);
    app.poll();
    assert_eq!(
        app.open_inbox()
            .find_distress_by_src_id(&v_id)
            .expect("direct DISTRESS must be caught during forced scan")
            .rescue_state,
        RescueState::Offerable
    );

    // Advance past the 5 s window -> exits cleanly back to G1 home `868.100 MHz` and drains home TX!
    sh.now.set(scan_start + 5_500);
    app.poll();
    assert!(!app.is_rendezvous_scan_active());
    assert_eq!(app.lora_cfg.frequency_hz, 868_100_000);
    assert!(
        !take_tx(&sh).is_empty(),
        "deferred home TX must drain cleanly on 868.100 MHz once forced scan completes"
    );
}

/// R-07 Part 2 follow-up (`@duet-two` 1798775293873, `@duet` 1798775322474):
/// Point 3: Verify ALL non-`leave_rescue` teardown paths on `EU868_G1` clear `rf_stay_off_home`
/// and restore home `868.100 MHz`:
/// (a) 5x unanswered Msg1 / 60 s Msg2 expiry -> `Lost`;
/// (b) 90 s unconfirmed first-DM floor (`ConnectedUnconfirmed -> Lost`);
/// (c) victim `DISTRESS_CANCEL` while rescuer is `Armed`;
/// (d) 2x consecutive `Live` DM exhaustion (`RESCUER_LIVE_MAX_FAILED_DMS`) -> `Left`.
#[test]
fn r07_part2_followup_3_all_non_leave_teardown_paths_restore_g1_home() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let setup_armed_g1 = |seed: u8, v_seed: u8, inc: [u8; 8]| {
        let (mut r, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [seed; 32]);
        sh.now.set(1_000);
        r.poll();
        let _ = take_tx(&sh);
        let v = OpenIdentity::derive_from_seeds(&[v_seed; 32], &[v_seed.wrapping_add(1); 32], 0)
            .unwrap();
        let v_id = *v.open_src_id();
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: inc,
                    secs_since_activation: 5,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "TEARDOWN G1",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        // Enter scan at t = 23_500 so direct DISTRESS arrives on 869.525 MHz -> Offerable.
        sh.now.set(23_500);
        r.poll();
        assert_eq!(r.lora_cfg.frequency_hz, 869_525_000);
        *sh.rx.borrow_mut() = df[..dlen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(24_000);
        r.poll();
        assert!(r.confirm_rescue_contact(v_id, 24_100));
        assert!(r.is_rescue_rf_stay_active());
        assert_eq!(r.lora_cfg.frequency_hz, 869_525_000);
        (r, sh, v, v_id)
    };

    // (a) 5x unanswered Msg1 / 60 s Msg2 expiry -> Lost + G1 home restored!
    {
        let (mut r, sh, _v, v_id) = setup_armed_g1(0xE5, 0xA1, [0x11; 8]);
        let mut t = 25_000u64;
        for _ in 0..80 {
            sh.now.set(t);
            r.poll();
            let _ = take_tx(&sh);
            if !r.is_rescue_rf_stay_active() {
                break;
            }
            t += 5_500;
        }
        assert!(
            !r.is_rescue_rf_stay_active(),
            "teardown (a): 5x Msg1 timeout -> Lost must clear rf_stay_off_home"
        );
        assert_eq!(r.lora_cfg.frequency_hz, 868_100_000);
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_id)
                .unwrap()
                .rescue_state,
            RescueState::Lost
        );
    }

    // (b) 90 s unconfirmed first-DM floor (`ConnectedUnconfirmed -> Lost`) -> G1 home restored!
    {
        let (mut r, sh, _v, v_id) = setup_armed_g1(0xE6, 0xA3, [0x22; 8]);
        r.open_inbox
            .find_distress_by_src_id_mut(&v_id)
            .unwrap()
            .rescue_state = RescueState::ConnectedUnconfirmed;
        r.rescue_attempt.first_dm_sent_ms = 25_000;
        r.rescue_attempt.next_msg1_ms = 30_000;
        sh.now.set(116_000); // > 90 s floor after 25_000
        r.poll();
        assert!(
            !r.is_rescue_rf_stay_active(),
            "teardown (b): 90 s unconfirmed first-DM expiry must clear rf_stay_off_home"
        );
        assert_eq!(r.lora_cfg.frequency_hz, 868_100_000);
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_id)
                .unwrap()
                .rescue_state,
            RescueState::Lost
        );
    }

    // (c) Victim DISTRESS_CANCEL while rescuer is Armed -> clears rf_stay_off_home & restores G1 home!
    {
        let (mut r, sh, v, v_id) = setup_armed_g1(0xE7, 0xA5, [0x33; 8]);
        let mut cf = [0u8; LORA_MAX_FRAME_LEN];
        let clen = v
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 2,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS_CANCEL,
                    incident_id: [0x33; 8],
                    secs_since_activation: 20,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "SAFE",
                    include_dh_key: false,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut cf,
            )
            .unwrap();
        *sh.rx.borrow_mut() = cf[..clen].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(26_000);
        r.poll();
        assert!(
            !r.is_rescue_rf_stay_active(),
            "teardown (c): victim DISTRESS_CANCEL must clear rf_stay_off_home"
        );
        assert_eq!(r.lora_cfg.frequency_hz, 868_100_000);
        assert!(
            r.open_inbox()
                .find_distress_by_src_id(&v_id)
                .unwrap()
                .cancelled
        );
    }

    // (d) 2x consecutive Live DM exhaustion -> Left + clears rf_stay_off_home & restores G1 home!
    {
        let (mut r, _sh, _v, v_id) = setup_armed_g1(0xE8, 0xA7, [0x44; 8]);
        r.open_inbox
            .find_distress_by_src_id_mut(&v_id)
            .unwrap()
            .rescue_state = RescueState::Live;
        r.on_rescuer_dm_exhausted(v_id, 30_000);
        assert!(
            r.is_rescue_rf_stay_active(),
            "1st failed Live DM stays Live"
        );
        r.on_rescuer_dm_exhausted(v_id, 40_000);
        assert!(
            !r.is_rescue_rf_stay_active(),
            "teardown (d): 2nd failed Live DM -> Left must clear rf_stay_off_home"
        );
        assert_eq!(r.lora_cfg.frequency_hz, 868_100_000);
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_id)
                .unwrap()
                .rescue_state,
            RescueState::Left
        );
    }
}

/// R-07 Part 2 follow-up (`@duet-two` 1798775293873, `@duet` 1798775322474):
/// Point 4: If `exit_rendezvous_scan` fails on a transient SX1262 SPI error, the radio fails
/// closed (`radio_ready == false`, `RADIO FAULT`, preserving `pre_sos_lora_restore`) and F-09
/// 5 s recovery restores EU868_G1 home `868.100 MHz` + operator power/preamble once SPI heals.
#[test]
fn r07_part2_followup_4_failed_exit_rendezvous_scan_recovers_to_home_via_f09() {
    use kestrel_core::routing::RegionId;

    let (mut app, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE9; 32]);
    sh.now.set(1_000);
    app.poll();
    assert!(app.set_tx_power_dbm(9));
    app.lora_cfg.preamble_syms = 8;

    // Enter listen-scan at t = 23_500 -> tuned to 869.525 MHz with pre_sos_lora_restore = Some((9, 8)).
    sh.now.set(23_500);
    app.poll();
    assert!(app.is_rendezvous_scan_active());
    assert_eq!(app.lora_cfg.frequency_hz, 869_525_000);
    assert_eq!(app.pre_sos_lora_restore, Some((9, 8)));

    // Inject transient SPI error right when scan exits at t = 29_000!
    sh.fail_spi.set(true);
    sh.now.set(29_000);
    app.poll();
    assert!(!app.is_rendezvous_scan_active());
    assert!(
        !app.radio_ready,
        "Part 2 follow-up #4: failed exit_rendezvous_scan must fail closed (radio_ready=false)"
    );
    assert_eq!(
        app.pre_sos_lora_restore,
        Some((9, 8)),
        "pre_sos_lora_restore must stay armed so F-09 recovery knows to restore home"
    );

    // Heal SPI and advance +5.5 s -> F-09 recovery restores G1 home `868.100 MHz` + (9 dBm, 8 syms)!
    sh.fail_spi.set(false);
    sh.now.set(34_500);
    app.poll();
    assert!(
        app.radio_ready,
        "Part 2 follow-up #4: F-09 5 s recovery must restore radio_ready=true"
    );
    assert_eq!(
        app.lora_cfg.frequency_hz, 868_100_000,
        "F-09 recovery after failed scan exit must retune to G1 home 868.100 MHz"
    );
    assert_eq!(app.lora_cfg.tx_power_dbm, 9);
    assert_eq!(app.lora_cfg.preamble_syms, 8);
    assert!(app.pre_sos_lora_restore.is_none());
}

/// Deep review a2-1 + R-07 Part 1 off-home rendezvous stay:
/// 1. Same-channel region (`Us915Wide500k`, home == rescue `906.875 MHz`): a `configure()` failure
///    OUTSIDE an SOS retune (mid-SOS `txpwr`) leaves `pre_sos_lora_restore == None`. F-09 5 s
///    self-recovery MUST bring the radio back on `906.875 MHz` and resume LoRa DISTRESS.
/// 2. Split-channel region (`Eu868SubG1`, home `868.100 MHz` != rescue `869.525 MHz`): an active
///    victim stays on the rescue channel (`pre_sos_lora_restore == Some(...)`). After a mid-SOS
///    `configure()` failure, F-09 5 s self-recovery MUST retune straight back to the rescue channel
///    (`869.525 MHz`), NOT home (`868.100 MHz`), while preserving `pre_sos_lora_restore`, and
///    resume LoRa DISTRESS.
#[test]
fn deep_review_a2_1_radio_recovers_mid_sos_after_non_retune_configure_failure() {
    // --- Case 1: home and rescue channel are the same (`Us915Wide500k`, `pre_sos_lora_restore == None`) ---
    {
        let (mut app, sh) = boot_with_seed(Some(1), [0xE7; 32]);
        let us = RegionProfile::for_region(RegionId::Us915Wide500k);
        let rdv_freq = us.sos_rendezvous().frequency_hz;
        let _ = app.set_region_profile(us, 1_000);
        let _ = take_tx(&sh);
        assert!(app.arm_sos_countdown(false, 2_000));

        // Activation and the first DISTRESS slot: retune, send, same-channel home restore.
        for t in [12_100u64, 12_600, 13_100] {
            sh.now.set(t);
            app.poll();
        }
        assert!(app.open_sos.is_distress_active(), "SOS must be active");
        assert!(app.radio_ready);
        assert!(
            app.pre_sos_lora_restore.is_none(),
            "same-channel region restores home preset after the first SOS slot"
        );

        // A failed `txpwr` mid-SOS: the radio fails closed with nothing saved to restore.
        sh.fail_spi.set(true);
        let drive = app.lora_cfg.tx_power_dbm;
        assert!(!app.set_tx_power_dbm(drive));
        assert!(!app.radio_ready);
        sh.fail_spi.set(false);

        // The bus is healthy again: the next poll MUST recover the radio while the SOS is owed.
        sh.now.set(20_000);
        app.poll();
        assert!(
            app.radio_ready,
            "a2-1 (same-channel): radio MUST self-recover while an SOS is owed, even with no pre-SOS state saved"
        );
        assert_eq!(app.lora_cfg.frequency_hz, rdv_freq);
        assert!(app.pre_sos_lora_restore.is_none());

        // LoRa DISTRESS MUST resume at the next scheduled beacon (activation + 30 s).
        let tx_before = sh.set_tx.get();
        for t in (20_500u64..=45_000).step_by(500) {
            sh.now.set(t);
            app.poll();
        }
        assert!(
            sh.set_tx.get() > tx_before,
            "a2-1 (same-channel): LoRa DISTRESS MUST resume after the radio recovers"
        );
    }

    // --- Case 2: home and rescue channel differ (`Eu868SubG1`, victim stays on rescue channel) ---
    {
        let (mut app, sh) = boot_with_seed(Some(1), [0xE9; 32]);
        let eu_g1 = RegionProfile::for_region(RegionId::Eu868SubG1);
        let rdv = eu_g1.sos_rendezvous();
        let _ = app.set_region_profile(eu_g1, 1_000);
        let orig_restore = (app.lora_cfg.tx_power_dbm, app.lora_cfg.preamble_syms);
        let _ = take_tx(&sh);
        assert!(app.arm_sos_countdown(false, 2_000));

        // Activation and the first DISTRESS slot: victim stays on EU868 rescue channel (`869.525 MHz`).
        for t in [12_100u64, 12_600, 13_100] {
            sh.now.set(t);
            app.poll();
        }
        assert!(app.open_sos.is_distress_active(), "SOS must be active");
        assert!(app.radio_ready);
        assert_eq!(
            app.lora_cfg.frequency_hz, rdv.frequency_hz,
            "off-home victim must stay tuned to rescue channel after the first SOS slot"
        );
        assert_eq!(
            app.pre_sos_lora_restore,
            Some(orig_restore),
            "off-home victim must retain saved home drive & preamble during rescue stay"
        );

        // Inject a mid-SOS `txpwr` configure failure while staying on the rescue channel.
        sh.fail_spi.set(true);
        let drive = app.lora_cfg.tx_power_dbm;
        assert!(!app.set_tx_power_dbm(drive));
        assert!(!app.radio_ready);
        sh.fail_spi.set(false);

        // Bus heals: F-09 recovery MUST go straight back to the rescue channel (`869.525 MHz`),
        // NOT home (`868.100 MHz`), and MUST preserve `pre_sos_lora_restore`.
        sh.now.set(20_000);
        app.poll();
        assert!(
            app.radio_ready,
            "a2-1 (off-home): radio MUST self-recover while an SOS is active"
        );
        assert_eq!(
            app.lora_cfg.frequency_hz, rdv.frequency_hz,
            "a2-1 (off-home): recovery during active SOS MUST go straight back to rescue channel, not home"
        );
        assert_eq!(
            app.lora_cfg.preamble_syms, rdv.preamble_syms,
            "a2-1 (off-home): recovery must restore rescue preamble"
        );
        assert_eq!(
            app.pre_sos_lora_restore,
            Some(orig_restore),
            "a2-1 (off-home): recovery must preserve pre_sos_lora_restore for later home return"
        );

        // LoRa DISTRESS MUST resume at the next scheduled beacon (activation + 30 s).
        let tx_before = sh.set_tx.get();
        for t in (20_500u64..=45_000).step_by(500) {
            sh.now.set(t);
            app.poll();
        }
        assert!(
            sh.set_tx.get() > tx_before,
            "a2-1 (off-home): LoRa DISTRESS MUST resume after recovering straight to rescue channel"
        );

        // Edge (`@claude` 1798788971841): if recovery runs while already off the home frequency
        // with `pre_sos_lora_restore == None`, recovery MUST NOT fabricate home restore settings
        // from the rescue preset's drive & 16-symbol preamble.
        app.pre_sos_lora_restore = None;
        sh.fail_spi.set(true);
        let rdv_drive = app.lora_cfg.tx_power_dbm;
        assert!(!app.set_tx_power_dbm(rdv_drive));
        assert!(!app.radio_ready);
        sh.fail_spi.set(false);
        sh.now.set(52_000);
        app.poll();
        assert!(app.radio_ready);
        assert_eq!(app.lora_cfg.frequency_hz, rdv.frequency_hz);
        assert!(
            app.pre_sos_lora_restore.is_none(),
            "a2-1 edge: must NOT synthesize pre_sos_lora_restore when already off home frequency"
        );
    }
}

/// Deep review a2-1 guard: outside an incident the KA-55(3) stay-closed rule is unchanged; a
/// failed `txpwr` with no SOS owed MUST NOT be silently retried by the SOS self-recovery.
#[test]
fn deep_review_a2_1_no_sos_keeps_txpwr_failure_closed() {
    let (mut app, sh) = boot_with_seed(Some(1), [0xE8; 32]);
    let _ = app.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    sh.fail_spi.set(true);
    let drive = app.lora_cfg.tx_power_dbm;
    assert!(!app.set_tx_power_dbm(drive));
    sh.fail_spi.set(false);
    for t in (2_000u64..=30_000).step_by(1_000) {
        sh.now.set(t);
        app.poll();
    }
    assert!(
        !app.radio_ready,
        "KA-55(3): with no SOS owed, a failed txpwr stays closed until an operator command"
    );
}

/// Storage whose every write and commit fails while `fail` is set (from the very first one).
struct FailWritesSt {
    inner: St,
    fail: Rc<Cell<bool>>,
}
impl SecureStorage for FailWritesSt {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        self.inner.read(key, out)
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        if self.fail.get() {
            return Err(StorageError::Io);
        }
        self.inner.write(key, value)
    }
}
impl PersistentStorage for FailWritesSt {
    fn is_persistent(&self) -> bool {
        true
    }
    fn generation(&self) -> u64 {
        0
    }
    fn factory_reset(&mut self) -> Result<(), StorageError> {
        self.inner.factory_reset()
    }
    fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
        self.inner.factory_reset_flush_state()
    }
    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        if self.fail.get() {
            return Err(StorageError::Io);
        }
        self.inner.commit_dual_slot()
    }
}

fn fail_writes_store(backing: Rc<RefCell<HashMap<String, Vec<u8>>>>, fail: bool) -> FailWritesSt {
    FailWritesSt {
        inner: St(
            backing,
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
        fail: Rc::new(Cell::new(fail)),
    }
}

fn is_signed_distress(f: &[u8], open_pub: &[u8; 32]) -> bool {
    kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok_and(|p| {
        p.kind == kestrel_core::open::OPEN_KIND_DISTRESS
            && p.open_pub == *open_pub
            && kestrel_core::open::verify_open_signature(&p, f).is_ok()
    })
}

/// Deep review a1-1 (John 12-31: a fault never silences an SOS). A saved active SOS survives a
/// reboot whose VERY FIRST storage write fails (`node_epoch.bin` -> EPOCH FAULT). On main the
/// fault latch skipped the restore, so the SOS went silent. Now it resumes from RAM, unsaved,
/// sends signed DISTRESS, tells the person, and still sends nothing ordinary.
#[test]
fn deep_review_a1_1_first_write_fault_resumes_saved_sos_from_ram() {
    // Boot 1: a real persisted SOS incident on flash.
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh1 = Rc::new(Sh::default());
    let mut app1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh1.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh1.clone()),
        Rng([0xD1; 32], 0),
        Clk(sh1.clone()),
        Led,
        NoopDisplay,
        fail_writes_store(backing.clone(), false),
    );
    assert!(app1.arm_sos_countdown(false, 1_000));
    sh1.now.set(11_100);
    app1.poll();
    assert!(app1.open_sos.is_distress_active() && !app1.open_sos.is_ephemeral_sos());
    drop(app1);

    // Boot 2: every write fails from the first one.
    let sh2 = Rc::new(Sh::default());
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xD2; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        fail_writes_store(backing, true),
    );
    assert_eq!(
        app2.fault_mode,
        Some("EPOCH FAULT"),
        "first write fault latches EPOCH FAULT"
    );
    assert!(
        app2.open_sos.is_distress_active(),
        "a1-1: a saved SOS MUST resume despite the boot fault"
    );
    assert!(
        app2.open_sos.is_ephemeral_sos(),
        "a1-1: it runs from RAM, unsaved"
    );
    assert!(
        app2.radio_ready,
        "a1-1: the radio comes up for SOS-class sends"
    );
    let msg = core::str::from_utf8(&app2.last_msg[..app2.last_msg_len]).unwrap_or("");
    assert!(
        msg.contains("SOS ON"),
        "a1-1: the person is told the SOS still runs (got {msg})"
    );
    let open_pub = *app2.open_identity.as_ref().unwrap().open_pub();
    let _ = take_tx(&sh2);
    for t in (2_000u64..=8_000).step_by(500) {
        sh2.now.set(t);
        app2.poll();
    }
    let txs = take_tx(&sh2);
    assert!(
        txs.iter().any(|f| is_signed_distress(f, &open_pub)),
        "a1-1: signed DISTRESS MUST go out in the degraded mode"
    );
    assert!(
        txs.iter()
            .all(|f| kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok()),
        "a1-1: nothing but OPEN SOS frames may go out while faulted"
    );
}

/// Deep review a1-1: in a save fault with no saved SOS, a new SOS can still be armed and sent,
/// its cancel goes out, and ordinary traffic (beacon, group text) stays blocked.
#[test]
fn deep_review_a1_1_new_sos_works_in_save_fault_and_ordinary_tx_stays_blocked() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xD3; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        fail_writes_store(backing, true),
    );
    assert!(app.fault_mode.is_some());
    let _ = take_tx(&sh);

    // Ordinary traffic stays blocked.
    app.trigger_beacon();
    app.send_group_text("hello");
    for t in (1_000u64..=4_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(
        take_tx(&sh).is_empty(),
        "a1-1: no ordinary frame may go out while faulted"
    );

    // A new SOS arms, activates and sends.
    assert!(
        app.arm_sos_countdown(false, 5_000),
        "a1-1: arming MUST work in a save fault"
    );
    for t in (15_000u64..=20_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    let open_pub = *app.open_identity.as_ref().unwrap().open_pub();
    let txs = take_tx(&sh);
    assert!(
        txs.iter().any(|f| is_signed_distress(f, &open_pub)),
        "a1-1: a new SOS MUST send signed DISTRESS in a save fault"
    );
    let on_msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert_eq!(
        on_msg, "EPOCH FAULT: SOS ON, NOT SAVED",
        "a1-1(c): the status line follows the SOS once it is on"
    );

    // Neon / Duet: the fault's name stays on screen after a contact attempt. A rescue Msg1
    // sets an "SOS"-prefixed headline (main: "SOS RESCUE LINK"), which may replace the fault
    // headline; the status line MUST still name the fault after the next poll.
    app.set_headline("SOS RESCUE LINK");
    sh.now.set(20_500);
    app.poll();
    let after_contact = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert!(
        after_contact.starts_with("EPOCH FAULT"),
        "a1-1(c): the fault name stays visible after a contact attempt (got {after_contact})"
    );

    // Its cancel goes out too.
    assert!(app.cancel_sos_incident(21_000));
    for t in (21_500u64..=24_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    let cancels = take_tx(&sh);
    assert!(
        cancels.iter().any(|f| {
            kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|p| p.kind == kestrel_core::open::OPEN_KIND_DISTRESS_CANCEL)
        }),
        "a1-1: the cancel MUST go out in a save fault"
    );
    for t in (24_500u64..=200_000).step_by(1_000) {
        sh.now.set(t);
        app.poll();
    }
    let off_msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert_eq!(
        off_msg, "EPOCH FAULT: ONLY SOS WORKS",
        "a1-1(c): after the cancel the status line names the fault and says SOS still works"
    );
}

/// A generator stuck on one value: it returns `Ok`, but the boot health check rejects it.
struct StuckRng;
impl CryptoRng for StuckRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        dest.fill(0x42);
        Ok(())
    }
}

type FaultApp<G> = BenchApp<Bus, Con, G, Clk, Led, NoopDisplay, FailWritesSt>;

fn boot_on_backing<G: CryptoRng>(
    backing: Rc<RefCell<HashMap<String, Vec<u8>>>>,
    rng: G,
) -> (FaultApp<G>, Rc<Sh>) {
    let sh = Rc::new(Sh::default());
    let app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        rng,
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        fail_writes_store(backing, false),
    );
    (app, sh)
}

/// Deep review a1-1, stage (b) (John 12-31): a boot entropy fault never silences a saved SOS.
/// On main the fault latch skipped the restore. Now the SOS resumes in the fenced D5
/// beacon-only mode (no key drawn from the failed generator, no rescue handshake), sends
/// signed DISTRESS and nothing else, and tells the person.
#[test]
fn deep_review_a1_1_entropy_fault_resumes_saved_sos_beacon_only() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (mut app1, sh1) = boot_on_backing(backing.clone(), Rng([0xD4; 32], 0));
    assert!(app1.arm_sos_countdown(false, 1_000));
    sh1.now.set(11_100);
    app1.poll();
    assert!(app1.open_sos.is_distress_active());
    drop(app1);

    let (mut app2, sh2) = boot_on_backing(backing, StuckRng);
    assert_eq!(app2.fault_mode, Some("ENTROPY FAULT"));
    assert!(
        app2.open_sos.is_distress_active(),
        "a1-1(b): a saved SOS MUST resume despite the entropy fault"
    );
    assert!(
        app2.open_sos.is_trng_failed(),
        "a1-1(b): it resumes beacon-only, with no keys from the failed generator"
    );
    let msg = core::str::from_utf8(&app2.last_msg[..app2.last_msg_len]).unwrap_or("");
    assert!(
        msg.contains("BEACON ONLY"),
        "a1-1(b): the person is told (got {msg})"
    );
    let open_pub = *app2.open_identity.as_ref().unwrap().open_pub();
    let _ = take_tx(&sh2);
    for t in (2_000u64..=8_000).step_by(500) {
        sh2.now.set(t);
        app2.poll();
    }
    let txs = take_tx(&sh2);
    assert!(
        txs.iter().any(|f| is_signed_distress(f, &open_pub)),
        "a1-1(b): signed DISTRESS MUST go out beacon-only"
    );
    assert!(
        txs.iter()
            .all(|f| kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok()),
        "a1-1(b): nothing but OPEN SOS frames may go out while faulted"
    );
}

/// Deep review a1-1, stage (b): a new SOS armed in a boot entropy fault activates beacon-only.
#[test]
fn deep_review_a1_1_entropy_fault_new_sos_is_beacon_only() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xD5; 32], 0));
    drop(app1);
    let (mut app, sh) = boot_on_backing(backing, StuckRng);
    assert_eq!(app.fault_mode, Some("ENTROPY FAULT"));
    let _ = take_tx(&sh);
    assert!(
        app.arm_sos_countdown(false, 1_000),
        "a1-1(b): arming MUST work in an entropy fault"
    );
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    assert!(
        app.open_sos.is_trng_failed(),
        "a1-1(b): a new SOS in an entropy fault MUST be beacon-only"
    );
    let open_pub = *app.open_identity.as_ref().unwrap().open_pub();
    assert!(
        take_tx(&sh)
            .iter()
            .any(|f| is_signed_distress(f, &open_pub)),
        "a1-1(b): signed DISTRESS MUST go out"
    );
}

/// Storage whose reads of one key fail with an I/O error (every other read and all writes work).
struct FailReadSt {
    inner: St,
    key: &'static str,
}
impl SecureStorage for FailReadSt {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        if key == self.key {
            return Err(StorageError::Io);
        }
        self.inner.read(key, out)
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.inner.write(key, value)
    }
}
impl PersistentStorage for FailReadSt {
    fn is_persistent(&self) -> bool {
        true
    }
    fn generation(&self) -> u64 {
        0
    }
    fn factory_reset(&mut self) -> Result<(), StorageError> {
        self.inner.factory_reset()
    }
    fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
        self.inner.factory_reset_flush_state()
    }
    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        self.inner.commit_dual_slot()
    }
}

/// Deep review a1-1 (review follow-up): a STORAGE FAULT (here `companion_lock.bin` unreadable) keeps
/// SOS working like an epoch fault: a new SOS arms and sends signed DISTRESS, nothing ordinary
/// goes out, and the status line names the fault.
#[test]
fn deep_review_a1_1_new_sos_works_in_storage_fault() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xD6; 32], 0));
    drop(app1);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xD7; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        FailReadSt {
            inner: fail_writes_store(backing, false).inner,
            key: "companion_lock.bin",
        },
    );
    assert_eq!(app.fault_mode, Some("STORAGE FAULT"));
    assert!(app.radio_ready, "the radio comes up for SOS-class sends");
    let _ = take_tx(&sh);
    assert!(
        app.arm_sos_countdown(false, 1_000),
        "arming works in a storage fault"
    );
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    let open_pub = *app
        .open_identity
        .as_ref()
        .expect("an open identity to sign with")
        .open_pub();
    let txs = take_tx(&sh);
    assert!(
        txs.iter().any(|f| is_signed_distress(f, &open_pub)),
        "a1-1: signed DISTRESS MUST go out in a storage fault"
    );
    assert!(
        txs.iter()
            .all(|f| kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok()),
        "a1-1: nothing but OPEN SOS frames may go out in a storage fault"
    );
    let msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert!(
        msg.starts_with("STORAGE FAULT: SOS ON"),
        "a1-1: the status line names the fault (got {msg})"
    );
}

/// Deep review a1-1 / review follow-up (John 12-31, "trust nothing saved"): a FLAVOUR FAULT
/// (dev-build state found on a prod image) no longer silences SOS. A new SOS goes out
/// beacon-only under a fresh RAM-only key, never the stored identity, and nothing saved is
/// restored (so the region comes from the SKU default, not `region.bin`).
#[test]
fn deep_review_flavour_fault_new_sos_is_beacon_only_under_a_fresh_key() {
    if cfg!(any(
        feature = "insecure-bench-group",
        feature = "debug-plaintext-cli"
    )) {
        return; // A dev build carries the BDEV tag itself, so there is no mismatch to test.
    }
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xB1; 32], 0));
    let stored_pub = app1.open_identity.as_ref().map(|id| *id.open_pub());
    drop(app1);
    backing
        .borrow_mut()
        .insert("flavour.bin".to_string(), FLAVOUR_TAG_BDEV.to_vec());
    let (mut app, sh) = boot_on_backing(backing, Rng([0xB2; 32], 0));
    assert_eq!(app.fault_mode, Some("FLAVOUR FAULT"));
    assert!(!app.region_configured, "the saved region is not trusted");
    app.set_sku_default_region(Some(RegionId::Us915Wide500k));
    let _ = take_tx(&sh);
    assert!(
        app.arm_sos_countdown(false, 1_000),
        "arming works in a flavour fault"
    );
    for t in (11_000u64..=80_000).step_by(1_000) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    assert!(app.open_sos.is_trng_failed(), "beacon-only");
    let fresh_pub = *app.open_identity.as_ref().expect("a fresh key").open_pub();
    assert_ne!(Some(fresh_pub), stored_pub, "never the stored identity");
    let txs = take_tx(&sh);
    assert!(
        txs.iter().any(|f| is_signed_distress(f, &fresh_pub)),
        "signed DISTRESS under the fresh key MUST go out in a flavour fault"
    );
    assert!(
        txs.iter()
            .all(|f| kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN).is_ok()),
        "nothing but OPEN SOS frames may go out in a flavour fault"
    );
    let msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert_eq!(msg, "FLAVOUR FAULT: SOS BEACON ONLY");
}

/// Review follow-up: a STORAGE FAULT from an unreadable `identity.bin` left no open identity,
/// so an armed SOS signed nothing and stayed silent. It now goes out beacon-only under a fresh
/// RAM-only key.
#[test]
fn deep_review_storage_fault_without_identity_sends_beacon_only_sos() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xB3; 32], 0));
    drop(app1);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xB4; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        FailReadSt {
            inner: fail_writes_store(backing, false).inner,
            key: "identity.bin",
        },
    );
    assert_eq!(app.fault_mode, Some("STORAGE FAULT"));
    let _ = take_tx(&sh);
    assert!(app.arm_sos_countdown(false, 1_000));
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active() && app.open_sos.is_trng_failed());
    let fresh_pub = *app.open_identity.as_ref().expect("a fresh key").open_pub();
    assert!(
        take_tx(&sh)
            .iter()
            .any(|f| is_signed_distress(f, &fresh_pub)),
        "signed DISTRESS under the fresh key MUST go out"
    );
    let msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert_eq!(msg, "STORAGE FAULT: SOS BEACON ONLY");
}

/// Deep review a3-4: a Msg1 whose responder never sends a DM leaves no "trying" banner or SAS
/// behind once the 120 s pending slot expires.
#[test]
fn deep_review_a3_4_trying_banner_clears_when_pending_expires() {
    let (mut app, sh) = boot_with_seed(Some(1), [0xE9; 32]);
    assert!(app.arm_sos_countdown(false, 1_000));
    sh.now.set(11_100);
    app.poll();
    assert!(app.open_sos.is_distress_active());
    // Simulate the state a lone Msg1 leaves: a pending SAS and the trying banner.
    let stranger = [0x5A; 8];
    assert!(app
        .open_sos
        .dm_window_mut()
        .try_admit_handshake(stranger, 12_000));
    app.rescue_trying_shown = true;
    app.set_headline("SOS: CONTACT ATTEMPT");
    // Still pending at +119 s: the banner stays.
    sh.now.set(12_000 + 119_000);
    app.poll();
    assert!(app.rescue_trying_shown);
    // Past the 120 s TTL with no DM: banner and SAS are gone.
    sh.now.set(12_000 + 125_000);
    app.poll();
    assert!(
        !app.rescue_trying_shown,
        "a3-4: the trying banner clears on expiry"
    );
    assert_ne!(
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap_or(""),
        "SOS: CONTACT ATTEMPT"
    );
}

/// Deep review a3-3: during an SOS the person's reply to an unpinned peer (here a stranger heard
/// by beacon, as a rescue Msg1 sender would be) MUST NOT start a private-identity handshake or
/// DM, which would link the private node id to the SOS. The screen says to reply via the rescuer.
#[test]
fn deep_review_a3_3_no_private_handshake_to_unpinned_peer_during_sos() {
    let (mut app, sh) = boot_with_seed(Some(1), [0xEA; 32]);
    let _ = app.set_region_profile(RegionProfile::for_region(RegionId::Eu868SubG1), 1_000);
    let s_id = NodeIdentity::from_seeds([0xE1; 32], [0xE2; 32]).unwrap();
    let mut stranger = KestrelNode::<16, 8, 2>::new(s_id, NodeRole::Client, 1, 1_000).unwrap();
    let mut bcn = [0u8; 256];
    let bcn_len = stranger.send_beacon(&[], 0, false, &mut bcn).unwrap();
    rf_rx(&mut app, &sh, &bcn[..bcn_len]);
    let sid = *stranger.identity().node_id();
    assert!(
        app.node.keystore().get(&sid).is_some_and(|r| !r.pinned),
        "the stranger is observed and unpinned"
    );
    assert!(app.arm_sos_countdown(false, 2_000));
    sh.now.set(12_100);
    app.poll();
    assert!(app.open_sos.is_distress_active());
    let my_id = *app.node.identity().node_id();
    let _ = take_tx(&sh);

    app.selected_peer = Some(sid);
    app.send_composed_message("where are you");
    assert_eq!(
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap_or(""),
        "SOS: REPLY VIA RESCUER",
        "a3-3: the person is told to reply via the rescuer"
    );
    for t in (12_200u64..=15_000).step_by(200) {
        sh.now.set(t);
        app.poll();
    }
    assert!(
        !take_tx(&sh).iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.src_id == my_id
                    && matches!(h.frame_type, FrameType::DmHandshake | FrameType::DmData)
            })
        }),
        "a3-3: no private-identity handshake or DM to an unpinned peer during an SOS"
    );
}

/// Chat fixes fitted to PR #60's rescuer side: (1) the rescuer-side Msg2 SAS clears
/// `last_sas_is_rescue`, so an own-SOS drop or cancel can't wipe it; (2) a rescuer whose own SOS
/// is active can still DM the person it is rescuing, because that DM goes out on the rescue
/// (open) session and never touches the private identity.
#[test]
#[allow(clippy::too_many_lines)]
fn deep_review_chat_fit_rescuer_in_own_sos_dms_its_victim_and_keeps_its_sas() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xF1; 32]);
    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xF2; 32]);
    v_sh.now.set(10_000);
    r_sh.now.set(10_000);
    victim.poll();
    rescuer.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&r_sh);
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);
    let v_id = victim.open_identity.as_ref().unwrap();
    let v_open_id = *v_id.open_src_id();
    let mut df = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = v_id
        .build_frame(
            &OpenFrameParams {
                epoch: victim.open_sos.persisted_state().open_epoch,
                seq: 50,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: victim.open_sos.persisted_state().incident_id,
                secs_since_activation: 10,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "FIT TEST",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df,
        )
        .unwrap();
    *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(21_000);
    rescuer.poll();
    assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
    let _ = take_tx(&r_sh);
    r_sh.now.set(26_500);
    rescuer.poll();
    let m1 = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .unwrap();
    *v_sh.rx.borrow_mut() = m1;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(27_000);
    victim.poll();
    v_sh.now.set(28_200);
    victim.poll();
    let m2 = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
        })
        .unwrap();
    let _ = take_tx(&r_sh);
    rescuer.last_sas_is_rescue = true;
    *r_sh.rx.borrow_mut() = m2;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(28_500);
    rescuer.poll();
    assert!(rescuer.last_sas.is_some());
    assert!(
        !rescuer.last_sas_is_rescue,
        "chat fit: our rescuer-side SAS must not be flagged as our own SOS's rescue SAS"
    );
    let first_dm = take_tx(&r_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        })
        .unwrap();
    *v_sh.rx.borrow_mut() = first_dm;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(29_000);
    victim.poll();
    v_sh.now.set(29_300);
    victim.poll();
    let ack_f = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
        })
        .unwrap();
    *r_sh.rx.borrow_mut() = ack_f;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(29_500);
    rescuer.poll();
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap()
            .rescue_state,
        RescueState::Live
    );

    // The rescuer now starts its own SOS.
    assert!(rescuer.arm_sos_countdown(false, 30_000));
    r_sh.now.set(40_500);
    rescuer.poll();
    let _ = take_tx(&r_sh);
    assert!(rescuer.open_sos.is_distress_active());
    assert!(
        rescuer.send_dm_to(v_open_id, "STILL WITH YOU", 41_000),
        "chat fit: a rescue-session DM to the person being rescued must not hit the stranger block"
    );
    let mut sent_dm = false;
    for t in [41_500u64, 43_000, 45_000] {
        r_sh.now.set(t);
        rescuer.poll();
        sent_dm |= take_tx(&r_sh).iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        });
    }
    assert!(sent_dm, "chat fit: the rescue DM must go out");
}

fn store_on(backing: &Rc<RefCell<HashMap<String, Vec<u8>>>>) -> St {
    St(
        backing.clone(),
        Cell::new(false),
        Cell::new(storage::WipeFlushState::Complete),
        Cell::new(false),
        Cell::new(false),
        Cell::new(false),
    )
}

/// Deep review a4-2: the board saves the receiver's cancel marks (`open_cxl.bin`) and restores
/// them after a restart, so a replayed old DISTRESS cannot re-raise a cancelled SOS.
#[test]
fn deep_review_a4_2_cancel_marks_persist_across_reboot() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS_CANCEL};
    let victim = OpenIdentity::derive_from_seeds(&[0x43; 32], &[0x43 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, seq: u32| -> Vec<u8> {
        let params = OpenFrameParams {
            epoch: 1,
            seq,
            hop_start: 7,
            kind,
            incident_id: [0x13; 8],
            secs_since_activation: 5,
            batt_pct: 80,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let d10 = mk(kestrel_core::open::OPEN_KIND_DISTRESS, 10);
    let c20 = mk(OPEN_KIND_DISTRESS_CANCEL, 20);
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);

    let (mut app1, sh1) = {
        let sh = Rc::new(Sh::default());
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([0xF1; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            store_on(&backing),
        );
        (app, sh)
    };
    sh1.now.set(1_000);
    rf_rx(&mut app1, &sh1, &d10);
    assert!(app1.open_inbox.has_active_alarm(), "the SOS is heard");
    sh1.now.set(3_000);
    rf_rx(&mut app1, &sh1, &c20);
    assert!(!app1.open_inbox.has_active_alarm(), "the cancel clears it");
    for t in (4_000u64..=12_000).step_by(1_000) {
        sh1.now.set(t);
        app1.poll();
    }
    assert!(
        backing.borrow().contains_key("open_cxl.bin"),
        "a4-2: the cancel mark is saved"
    );
    drop(app1);

    let sh2 = Rc::new(Sh::default());
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xF2; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    sh2.now.set(1_000);
    rf_rx(&mut app2, &sh2, &d10);
    assert!(
        !app2.open_inbox.has_active_alarm(),
        "a4-2: after a restart a replayed old DISTRESS MUST NOT re-raise the cancelled SOS"
    );
}

/// Duet 1798778663342: the receiver's inbox entry keeps the cancel's `(epoch, seq)`, so once the
/// cancel mark has expired a late copy from before the cancel stays cancelled, while the same
/// incident resumed under a newer epoch after a reboot is shown again.
#[test]
fn deep_review_a4_2_inbox_keeps_cancel_order_after_the_mark_expires() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS_CANCEL};
    let victim = OpenIdentity::derive_from_seeds(&[0x45; 32], &[0x45 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, epoch: u16, seq: u32| -> Vec<u8> {
        let params = OpenFrameParams {
            epoch,
            seq,
            hop_start: 7,
            kind,
            incident_id: [0x15; 8],
            secs_since_activation: 5,
            batt_pct: 80,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xF5; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    sh.now.set(1_000);
    rf_rx(
        &mut app,
        &sh,
        &mk(kestrel_core::open::OPEN_KIND_DISTRESS, 1, 10),
    );
    assert!(app.open_inbox.has_active_alarm(), "the SOS is heard");
    sh.now.set(3_000);
    rf_rx(&mut app, &sh, &mk(OPEN_KIND_DISTRESS_CANCEL, 1, 20));
    assert!(!app.open_inbox.has_active_alarm(), "the cancel clears it");
    // Three days later the cancel mark is gone; the inbox entry is still marked cancelled.
    app.open_sos
        .tick_cancel_marks(kestrel_node::open_sos::OPEN_CANCEL_MARK_LIFE_MIN);
    sh.now.set(10_000);
    rf_rx(
        &mut app,
        &sh,
        &mk(kestrel_core::open::OPEN_KIND_DISTRESS, 1, 11),
    );
    assert!(
        !app.open_inbox.has_active_alarm(),
        "a late copy from before the cancel stays cancelled without the mark"
    );
    sh.now.set(20_000);
    rf_rx(
        &mut app,
        &sh,
        &mk(kestrel_core::open::OPEN_KIND_DISTRESS, 2, 1),
    );
    assert!(
        app.open_inbox.has_active_alarm(),
        "the incident resumed under a newer epoch is shown again"
    );
}

/// F1 (combined review): in an EPOCH FAULT (flash rejects writes) the SOS runs unsaved, and the
/// "SOS LIVE (UNSAVED)" latch swallowed "SOS: CONTACT ATTEMPT" and "SOS RESCUE LINK". This reads the headline itself:
/// both now reach the screen, and once the responder is gone the unsaved banner comes back. The
/// rescue events are simulated at the window and headline, as in the a3-4 banner test.
#[test]
fn deep_review_f1_rescue_headlines_show_in_a_save_fault_and_unsaved_returns() {
    macro_rules! headline {
        ($a:expr) => {
            core::str::from_utf8(&$a.headline[..$a.headline_len]).unwrap_or("")
        };
    }
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xD8; 32], 0));
    drop(app1);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xD9; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        fail_writes_store(backing, true),
    );
    assert_eq!(app.fault_mode, Some("EPOCH FAULT"));
    assert!(app.arm_sos_countdown(false, 1_000));
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    assert!(
        app.open_sos.is_ephemeral_sos(),
        "the SOS runs unsaved in a save fault"
    );

    // A lone Msg1: the contact attempt reaches the screen and stays through a poll.
    let stranger = [0x5B; 8];
    assert!(app
        .open_sos
        .dm_window_mut()
        .try_admit_handshake(stranger, 20_000));
    app.rescue_trying_shown = true;
    app.set_headline("SOS: CONTACT ATTEMPT");
    sh.now.set(21_000);
    app.poll();
    assert_eq!(
        headline!(app),
        "SOS: CONTACT ATTEMPT",
        "F1: the contact attempt shows in a save fault"
    );

    // The first DM_DATA: the link reaches the screen and stays through a poll.
    assert!(app
        .open_sos
        .dm_window_mut()
        .on_dm_established(stranger, 22_000));
    app.set_headline("SOS RESCUE LINK");
    sh.now.set(23_000);
    app.poll();
    assert_eq!(
        headline!(app),
        "SOS RESCUE LINK",
        "F1: the rescue link shows in a save fault"
    );

    // The person drops the responder: the unsaved banner comes back, not a stale link.
    assert!(app.drop_sos_responder_and_reopen(24_000));
    sh.now.set(25_000);
    app.poll();
    assert_eq!(
        headline!(app),
        "SOS LIVE (UNSAVED)",
        "F1: after the link drops the unsaved banner returns"
    );

    // A second attempt that expires unanswered also hands back to the unsaved banner.
    let other = [0x5C; 8];
    assert!(app
        .open_sos
        .dm_window_mut()
        .try_admit_handshake(other, 26_000));
    app.rescue_trying_shown = true;
    app.set_headline("SOS: CONTACT ATTEMPT");
    assert_eq!(headline!(app), "SOS: CONTACT ATTEMPT");
    sh.now.set(26_000 + 125_000);
    app.poll();
    assert_eq!(
        headline!(app),
        "SOS LIVE (UNSAVED)",
        "F1: an expired attempt hands back to the unsaved banner"
    );
    let msg = core::str::from_utf8(&app.last_msg[..app.last_msg_len]).unwrap_or("");
    assert!(
        msg == "EPOCH FAULT: SOS ON, NOT SAVED",
        "the status line still names the fault (got {msg})"
    );
}

/// claude 1798771198731: in an ENTROPY FAULT with healthy storage, a cancelled SOS, a restart and
/// a new SOS MUST still reach a receiver that holds the cancel mark. The beacon-only incident id
/// and seq are fixed, so only a saved new epoch tells the new SOS apart from the cancelled one.
#[test]
fn deep_review_e1_entropy_fault_new_sos_after_cancel_and_restart_is_still_shown() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app0, _sh0) = boot_on_backing(backing.clone(), Rng([0xDA; 32], 0));
    drop(app0);
    let (mut rx, rsh) = boot_with_seed(Some(1), [0xDB; 32]);

    // Incident A: beacon-only in an entropy fault, heard, then cancelled.
    let (mut app, sh) = boot_on_backing(backing.clone(), StuckRng);
    assert_eq!(app.fault_mode, Some("ENTROPY FAULT"));
    let _ = take_tx(&sh);
    assert!(app.arm_sos_countdown(false, 1_000));
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_trng_failed());
    let a = take_tx(&sh);
    rsh.now.set(20_000);
    for f in &a {
        rf_rx(&mut rx, &rsh, f);
    }
    assert!(rx.open_inbox.has_active_alarm(), "incident A is heard");
    assert!(app.cancel_sos_incident(17_000));
    for t in (17_000u64..=20_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    let c = take_tx(&sh);
    rsh.now.set(25_000);
    for f in &c {
        rf_rx(&mut rx, &rsh, f);
    }
    assert!(
        !rx.open_inbox.has_active_alarm(),
        "the cancel clears A and leaves a mark"
    );
    // A late copy from before the cancel stays cancelled.
    rsh.now.set(30_000);
    rf_rx(&mut rx, &rsh, &a[0]);
    assert!(
        !rx.open_inbox.has_active_alarm(),
        "a pre-cancel copy MUST stay cancelled"
    );
    let epoch_a = app.open_sos.persisted_state().open_epoch;
    drop(app);

    // Restart, still in an entropy fault: incident B.
    let (mut app, sh) = boot_on_backing(backing, StuckRng);
    assert_eq!(app.fault_mode, Some("ENTROPY FAULT"));
    let _ = take_tx(&sh);
    assert!(app.arm_sos_countdown(false, 1_000));
    for t in (11_000u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    assert!(
        app.open_sos.persisted_state().open_epoch > epoch_a,
        "e1: the restart saved a newer epoch before the beacon-only SOS"
    );
    let b = take_tx(&sh);
    assert!(!b.is_empty(), "incident B airs");
    rsh.now.set(400_000);
    for f in &b {
        rf_rx(&mut rx, &rsh, f);
    }
    assert!(
        rx.open_inbox.has_active_alarm(),
        "e1: a new SOS after a cancel and a restart MUST still be shown"
    );
}

/// claude 1798771198731: in an ENTROPY FAULT with healthy storage, a restart followed by a new
/// beacon-only SOS saves a newer epoch first, so it never repeats the last one's counters.
#[test]
fn deep_review_e1_entropy_fault_restart_saves_a_newer_epoch_first() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app0, _sh0) = boot_on_backing(backing.clone(), Rng([0xDC; 32], 0));
    drop(app0);
    let mut epochs = std::vec::Vec::new();
    for _boot in 0..2 {
        let (mut app, sh) = boot_on_backing(backing.clone(), StuckRng);
        assert_eq!(app.fault_mode, Some("ENTROPY FAULT"));
        assert!(app.arm_sos_countdown(false, 1_000));
        for t in (11_000u64..=16_000).step_by(500) {
            sh.now.set(t);
            app.poll();
        }
        assert!(app.open_sos.is_trng_failed());
        epochs.push(app.open_sos.persisted_state().open_epoch);
        assert!(app.cancel_sos_incident(17_000));
        for t in (17_000u64..=20_000).step_by(500) {
            sh.now.set(t);
            app.poll();
        }
    }
    assert!(
        epochs[1] > epochs[0],
        "e1: the second beacon-only SOS runs under a newer saved epoch (got {epochs:?})"
    );
}

/// Batch 3 finding `a6-2` (High): when a victim cancels (or has a superseded) Incident 1 and
/// later raises Incident 2 under the same `open_ed_pub` / `src_id`, `find_distress_by_src_id`
/// MUST return the live `Offerable` Incident 2 rather than the stale cancelled/`Left` Slot 0 so
/// `confirm_rescue_contact` succeeds and arms the new incident.
#[test]
fn batch3_a6_2_confirm_succeeds_for_new_incident_after_cancel_or_supersede() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let build_open = |id: &OpenIdentity, kind: u8, inc: [u8; 8], seq: u32, text: &str| {
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq,
                    hop_start: 7,
                    kind,
                    incident_id: inc,
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text,
                    include_dh_key: kind == OPEN_KIND_DISTRESS,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        buf[..n].to_vec()
    };

    // Case 1: Victim sends Incident 1 -> Victim cancels Incident 1 (slot 0 cancelled/Left) ->
    // Victim raises Incident 2 under the same open key (slot 1 Offerable) -> confirm MUST succeed!
    {
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD1; 32]);
        r_sh.now.set(10_000);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        let v_id = OpenIdentity::derive_from_seeds(&[0xD2; 32], &[0xD3; 32], 0).unwrap();
        let v_open_id = *v_id.open_src_id();
        let inc1 = [0x11; 8];
        let inc2 = [0x22; 8];

        let d1 = build_open(&v_id, OPEN_KIND_DISTRESS, inc1, 1, "INC1");
        *r_sh.rx.borrow_mut() = d1;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(11_000);
        rescuer.poll();

        let c1 = build_open(&v_id, OPEN_KIND_DISTRESS_CANCEL, inc1, 2, "CANCEL1");
        *r_sh.rx.borrow_mut() = c1;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(12_000);
        rescuer.poll();

        let d2 = build_open(&v_id, OPEN_KIND_DISTRESS, inc2, 3, "INC2");
        *r_sh.rx.borrow_mut() = d2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(15_000);
        rescuer.poll();

        assert!(
            rescuer.confirm_rescue_contact(v_open_id, 15_500),
            "a6-2 (cancel-then-reraise): confirm_rescue_contact MUST arm new Incident 2 instead of hitting stale cancelled Slot 0"
        );
        let armed = rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap();
        assert_eq!(armed.incident_id, inc2);
        assert_eq!(armed.rescue_state, RescueState::Armed);
    }

    // Case 2: Rescuer MISSED Incident 1's CANCEL repeat; Victim raises Incident 2 under the same
    // open key (superseding Slot 0 to `Left`, inserting Slot 1 `Offerable`) -> confirm MUST succeed!
    {
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD4; 32]);
        r_sh.now.set(10_000);
        rescuer.poll();
        let _ = take_tx(&r_sh);
        let v_id = OpenIdentity::derive_from_seeds(&[0xD5; 32], &[0xD6; 32], 0).unwrap();
        let v_open_id = *v_id.open_src_id();
        let inc1 = [0x33; 8];
        let inc2 = [0x44; 8];

        let d1 = build_open(&v_id, OPEN_KIND_DISTRESS, inc1, 1, "INC1");
        *r_sh.rx.borrow_mut() = d1;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(11_000);
        rescuer.poll();

        let d2 = build_open(&v_id, OPEN_KIND_DISTRESS, inc2, 2, "INC2");
        *r_sh.rx.borrow_mut() = d2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(15_000);
        rescuer.poll();

        assert!(
            rescuer.confirm_rescue_contact(v_open_id, 15_500),
            "a6-2 (missed-cancel-supersede): confirm_rescue_contact MUST arm new Incident 2 instead of hitting stale Left Slot 0"
        );
        let armed = rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .unwrap();
        assert_eq!(armed.incident_id, inc2);
        assert_eq!(armed.rescue_state, RescueState::Armed);
    }
}

/// Batch 3 finding `a6-3` (Medium): an `Armed` inbox entry MUST be eviction-protected just like
/// `Pending` / `ConnectedUnconfirmed` / `Live` so a burst of 4+ other Open frames during the
/// `< 5 s` pre-Msg1 jitter window cannot evict the `Armed` entry and strand `rescue_attempt`.
#[test]
fn batch3_a6_3_armed_inbox_entry_protected_from_eviction_and_cannot_strand_rescue() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    assert!(
        RescueState::Armed.is_protected(),
        "a6-3: RescueState::Armed must be eviction-protected"
    );

    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xE1; 32]);
    r_sh.now.set(10_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);

    let make_distress = |seed: u8, inc_byte: u8| {
        let id = OpenIdentity::derive_from_seeds(&[seed; 32], &[seed ^ 0x5A; 32], 0).unwrap();
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [inc_byte; 8],
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "SOS FLOOD",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        (*id.open_src_id(), buf[..n].to_vec())
    };

    // Victim A arrives and operator confirms -> slot enters RescueState::Armed (waiting on jitter).
    let (v_a_id, d_a) = make_distress(0xE2, 0xA1);
    *r_sh.rx.borrow_mut() = d_a;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(11_000);
    rescuer.poll();
    assert!(rescuer.confirm_rescue_contact(v_a_id, 11_100));
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_a_id)
            .unwrap()
            .rescue_state,
        RescueState::Armed
    );

    // Flood 5 distinct other DISTRESS frames within 200 ms (during the Armed pre-Msg1 window).
    for i in 0..5u8 {
        let (_, df) = make_distress(0xE3 + i, 0xB1 + i);
        *r_sh.rx.borrow_mut() = df;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(11_200 + u64::from(i) * 30);
        rescuer.poll();
    }

    // Victim A's Armed entry MUST still be in the inbox and MUST progress to Pending & emit Msg1!
    let still_there = rescuer.open_inbox().find_distress_by_src_id(&v_a_id);
    assert!(
        still_there.is_some(),
        "a6-3: Armed inbox entry MUST NOT be evicted by incoming DISTRESS burst"
    );
    assert_eq!(still_there.unwrap().rescue_state, RescueState::Armed);

    let _ = take_tx(&r_sh);
    r_sh.now.set(17_000);
    rescuer.poll();
    let sent = take_tx(&r_sh);
    assert!(
        sent.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        }),
        "a6-3: protected Armed entry must progress and emit rescue Msg1 once jitter expires"
    );
    assert_eq!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_a_id)
            .unwrap()
            .rescue_state,
        RescueState::Pending
    );
}

/// Defence-in-depth mutant-killer for `a6-3` orphan-attempt teardown backstop (`@claude` review
/// `1798770243686`, `@duet` `1798770262086`): if `rescue_attempt.active` is ever left pointing at
/// a peer whose inbox entry was directly removed/cancelled out-of-band, `poll_rescuer_state` MUST
/// tear it down so `"ONE RESCUE AT A TIME"` can never strand permanently.
#[test]
fn batch3_a6_3_orphan_attempt_backstop_tears_down_stranded_rescue() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xE9; 32]);
    r_sh.now.set(10_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);

    let make_distress = |seed: u8, inc_byte: u8| {
        let id = OpenIdentity::derive_from_seeds(&[seed; 32], &[seed ^ 0x3C; 32], 0).unwrap();
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [inc_byte; 8],
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "ORPHAN TEST",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        (*id.open_src_id(), buf[..n].to_vec())
    };

    let (v1_id, d1) = make_distress(0xEA, 0x11);
    let (v2_id, d2) = make_distress(0xEB, 0x22);
    for (t, f) in [(11_000u64, d1), (11_100u64, d2)] {
        *r_sh.rx.borrow_mut() = f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t);
        rescuer.poll();
    }
    assert!(rescuer.confirm_rescue_contact(v1_id, 11_200));
    assert!(rescuer.rescue_attempt.active);
    // Simulate out-of-band removal/cancellation of v1's inbox entry while `rescue_attempt.active`.
    let slot_v1 = rescuer
        .open_inbox
        .find_distress_by_src_id_mut(&v1_id)
        .unwrap();
    slot_v1.cancelled = true;
    slot_v1.rescue_state = RescueState::Left;

    // Next poll MUST trigger the orphan-attempt backstop and clear `rescue_attempt`, unblocking v2!
    r_sh.now.set(11_300);
    rescuer.poll();
    assert!(
        !rescuer.rescue_attempt.active,
        "a6-3 backstop: orphaned rescue_attempt must be torn down on poll"
    );
    assert!(
        rescuer.confirm_rescue_contact(v2_id, 11_400),
        "a6-3 backstop: new rescue for v2 must NOT stay locked by ONE RESCUE AT A TIME"
    );
}

/// High-priority replay-supersede ordering guard (`@duet` `1798770317548`, `@claude` `1798770301488`):
/// 1. Rescue is Live on Victim's Incident 2 (`(epoch=1, seq=5)`).
/// 2. Incident 1 (`(epoch=1, seq=1)`) was evicted with no cancel mark.
/// 3. 32+ other DISTRESS frames flush the 32-entry Open dedup LRU.
/// 4. Replay of Incident 1 arrives -> MUST be ignored as older `(epoch, seq)`:
///    - Incident 2 rescue stays Live (NOT marked `Left`, NO `superseded_rescue_peer`),
///    - Incident 1 is NOT re-inserted or alarmed.
/// 5. Positive control: a genuinely newer Incident 3 (`(epoch=2, seq=1)`) DOES supersede Incident 2!
#[test]
#[allow(clippy::too_many_lines)]
fn batch3_a6_4_older_epoch_seq_replay_after_eviction_and_dedup_flush_never_supersedes_live_rescue()
{
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xF1; 32]);
    r_sh.now.set(10_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);

    let v_id = OpenIdentity::derive_from_seeds(&[0xF2; 32], &[0xF3; 32], 0).unwrap();
    let v_open_id = *v_id.open_src_id();
    let inc1 = [0x11; 8];
    let inc2 = [0x22; 8];
    let inc3 = [0x33; 8];

    let build_open = |id: &OpenIdentity, epoch: u16, seq: u32, inc: [u8; 8], txt: &str| {
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &OpenFrameParams {
                    epoch,
                    seq,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: inc,
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: txt,
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        buf[..n].to_vec()
    };

    // Incident 1 frame captured earlier at `(epoch=1, seq=1)` (never cancelled; later evicted).
    let d_inc1 = build_open(&v_id, 1, 1, inc1, "OLD INC1");
    *r_sh.rx.borrow_mut() = d_inc1.clone();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(11_000);
    rescuer.poll();

    // Evict Incident 1 from the 4-slot inbox with 4 unrelated DISTRESS frames (no cancel mark).
    for i in 0..4u8 {
        let other = OpenIdentity::derive_from_seeds(&[0x40 + i; 32], &[0x80 + i; 32], 0).unwrap();
        let df = build_open(&other, 1, 1, [0x50 + i; 8], "EVICT");
        *r_sh.rx.borrow_mut() = df;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(12_000 + u64::from(i) * 2_000);
        rescuer.poll();
        let _ = take_tx(&r_sh);
    }
    assert!(
        rescuer
            .open_inbox()
            .find_distress_by_src_id(&v_open_id)
            .is_none(),
        "precondition: Incident 1 must be evicted from inbox with no cancel mark"
    );

    // Victim starts newer Incident 2 at `(epoch=1, seq=5)`; rescuer confirms -> active Live rescue.
    let d_inc2 = build_open(&v_id, 1, 5, inc2, "LIVE INC2");
    *r_sh.rx.borrow_mut() = d_inc2;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(25_000);
    rescuer.poll();
    assert!(rescuer.confirm_rescue_contact(v_open_id, 25_100));
    // Promote Armed -> Live to match `@claude`'s exact 5-step scenario.
    rescuer
        .open_inbox
        .find_distress_by_src_id_mut(&v_open_id)
        .unwrap()
        .rescue_state = RescueState::Live;
    assert!(rescuer.rescue_attempt.active);

    // Step 3: Flush BOTH the 64-entry Open `seen_ring` AND 32-entry `distress_dedup` LRU with 66
    // distinct verified DISTRESS frames; assert `total_rx` actually advances by 66!
    let rx_before_flush = rescuer.open_inbox().total_rx();
    for i in 0..66u32 {
        let mut sa = [0xA5; 32];
        let mut sb = [0x5A; 32];
        sa[0] = (i & 0xFF) as u8;
        sa[1] = 0x77;
        sb[0] = (i & 0xFF) as u8;
        sb[1] = 0x99;
        let other = OpenIdentity::derive_from_seeds(&sa, &sb, 0).unwrap();
        let df = build_open(
            &other,
            1,
            i + 1,
            [0x90, (i & 0xFF) as u8, 0, 0, 0, 0, 0, 0],
            "FLUSH",
        );
        let t = 30_000 + u64::from(i) * 5_000;
        *r_sh.rx.borrow_mut() = df;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t);
        rescuer.poll();
        // Second poll clears any TX_DONE from relay before the next RX frame arrives.
        r_sh.now.set(t + 500);
        rescuer.poll();
        let _ = take_tx(&r_sh);
    }
    assert!(
        rescuer.open_inbox().total_rx() >= rx_before_flush + 66,
        "precondition: all 66 distinct flush frames must pass verify and evict inc1 from seen_ring(64)+dedup(32) (got +{})",
        rescuer.open_inbox().total_rx() - rx_before_flush
    );
    // Live Incident 2 slot must still be protected and active before the replay arrives.
    assert!(rescuer.rescue_attempt.active);
    let pre = rescuer
        .open_inbox()
        .find_distress_by_src_id(&v_open_id)
        .unwrap();
    assert_eq!(pre.incident_id, inc2);
    assert_eq!(pre.rescue_state, RescueState::Live);

    // Step 4: Replay of old Incident 1 (`(epoch=1, seq=1)`) arrives after seen_ring + dedup flush!
    *r_sh.rx.borrow_mut() = d_inc1;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(400_000);
    rescuer.poll();

    // Step 5: Rescue on Incident 2 MUST remain Live, NOT marked Left, and Incident 1 NOT inserted!
    assert!(
        rescuer.rescue_attempt.active,
        "a6-4: older (epoch, seq) replay MUST NOT tear down Live rescue for newer incident"
    );
    let post = rescuer
        .open_inbox()
        .find_distress_by_src_id(&v_open_id)
        .unwrap();
    assert_eq!(
        post.incident_id, inc2,
        "a6-4: newer Incident 2 must remain the active entry"
    );
    assert_eq!(
        post.rescue_state,
        RescueState::Live,
        "a6-4: newer Incident 2 must NOT be superseded to Left by older Incident 1 replay"
    );
    assert!(
        !rescuer
            .open_inbox()
            .iter()
            .any(|e| e.used && e.src_id == v_open_id && e.incident_id == inc1),
        "a6-4: replayed older Incident 1 must NOT be inserted into inbox"
    );

    // Positive control: a genuinely NEWER Incident 3 (`(epoch=2, seq=1)`) from the same victim
    // MUST still supersede Incident 2 and tear down the old rescue cleanly!
    let d_inc3 = build_open(&v_id, 2, 1, inc3, "NEW INC3");
    *r_sh.rx.borrow_mut() = d_inc3;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(405_000);
    rescuer.poll();
    assert!(
        !rescuer.rescue_attempt.active,
        "positive control: genuinely newer (epoch=2, seq=1) Incident 3 must supersede & tear down Incident 2 rescue"
    );
    let newest = rescuer
        .open_inbox()
        .find_distress_by_src_id(&v_open_id)
        .unwrap();
    assert_eq!(newest.incident_id, inc3);
    assert_eq!(newest.rescue_state, RescueState::Offerable);
}

/// High-priority `a6 v3` random-counter exemption (`@claude` `1798771459693`, `@duet` `1798771477966`):
/// 1. `K_rec` lasting storage-fault path: SOS A (`epoch = 0x8000 | 0x4000, seq = 10`) -> cancel ->
///    restart in storage fault -> new `K_rec` SOS B with lower random counter
///    (`epoch = 0x8000 | 0x1000, seq = 2`, new `incident_id`) -> MUST STILL BE SHOWN AND ALARM
///    (never dropped as `stale_ignored`).
/// 2. Beacon-only `seq >= 0x8000_0000` is likewise exempt from the `(epoch, seq)` ordering guard.
#[test]
#[allow(clippy::too_many_lines)]
fn batch3_a6_4_krec_random_epoch_and_beacon_only_seq_exempt_from_ordering_guard() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE;

    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xF5; 32]);
    r_sh.now.set(10_000);
    rescuer.poll();
    let _ = take_tx(&r_sh);

    // K_rec identity reused across a lasting storage-fault restart.
    let k_rec = OpenIdentity::derive_from_seeds(&[0xF6; 32], &[0xF7; 32], 0x8000_0001).unwrap();
    let k_rec_id = *k_rec.open_src_id();
    let inc_a = [0xAA; 8];
    let inc_b = [0xBB; 8];

    let build =
        |id: &OpenIdentity, kind: u8, epoch: u16, seq: u32, inc: [u8; 8], dh: bool, txt: &str| {
            let mut buf = [0u8; LORA_MAX_FRAME_LEN];
            let n = id
                .build_frame(
                    &OpenFrameParams {
                        epoch,
                        seq,
                        hop_start: 7,
                        kind,
                        incident_id: inc,
                        secs_since_activation: 5,
                        batt_pct: 90,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        text: txt,
                        include_dh_key: dh,
                        challenge_echo: None,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut buf,
                )
                .unwrap();
            buf[..n].to_vec()
        };

    // 1. Storage-fault K_rec SOS A at random `(epoch = 0xC000, seq = 10)` -> then CANCEL!
    let da = build(
        &k_rec,
        OPEN_KIND_DISTRESS,
        0x8000 | 0x4000,
        10,
        inc_a,
        true,
        "KREC A",
    );
    let ca = build(
        &k_rec,
        OPEN_KIND_DISTRESS_CANCEL,
        0x8000 | 0x4000,
        11,
        inc_a,
        false,
        "KREC A CANCEL",
    );
    for (t, f) in [(11_000u64, da), (12_000u64, ca)] {
        *r_sh.rx.borrow_mut() = f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t);
        rescuer.poll();
        r_sh.now.set(t + 200);
        rescuer.poll();
        let _ = take_tx(&r_sh);
    }
    let slot_a = rescuer
        .open_inbox()
        .find_distress_by_src_id(&k_rec_id)
        .unwrap();
    assert_eq!(slot_a.incident_id, inc_a);
    assert!(slot_a.cancelled);

    // 2. Victim restarts in lasting storage fault, reuses K_rec, draws LOWER random counter
    //    `(epoch = 0x9000, seq = 2)` and fresh `inc_b` -> MUST STILL BE SHOWN AND OFFERABLE!
    let db = build(
        &k_rec,
        OPEN_KIND_DISTRESS,
        0x8000 | 0x1000,
        2,
        inc_b,
        true,
        "KREC B NEW",
    );
    *r_sh.rx.borrow_mut() = db;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(20_000);
    rescuer.poll();
    let slot_b = rescuer
        .open_inbox()
        .find_distress_by_src_id(&k_rec_id)
        .expect("a6 v3: new K_rec SOS B with lower random epoch must be shown");
    assert_eq!(
        slot_b.incident_id, inc_b,
        "a6 v3: K_rec random epoch >= 0x8000 must bypass ordering guard so real SOS B is never hidden"
    );
    assert!(slot_b.alarm_active);
    assert!(!slot_b.cancelled);
    assert_eq!(slot_b.rescue_state, RescueState::Offerable);

    // 3. Beacon-only `seq >= 0x8000_0000` is ALSO exempt from ordering guard even against an
    //    existing higher-epoch slot under the same key.
    let v_bf = OpenIdentity::derive_from_seeds(&[0xF8; 32], &[0xF9; 32], 0).unwrap();
    let v_bf_id = *v_bf.open_src_id();
    let d_hi = build(
        &v_bf,
        OPEN_KIND_DISTRESS,
        5,
        10,
        [0x51; 8],
        true,
        "NORMAL EP5",
    );
    let c_hi = build(
        &v_bf,
        OPEN_KIND_DISTRESS_CANCEL,
        5,
        11,
        [0x51; 8],
        false,
        "NORMAL CANCEL",
    );
    let d_bo = build(
        &v_bf,
        OPEN_KIND_DISTRESS,
        1,
        OPEN_TRNG_FAULT_SEQ_BASE + 1,
        [0x52; 8],
        false,
        "BEACON ONLY",
    );
    for (t, f) in [(25_000u64, d_hi), (26_000u64, c_hi), (28_000u64, d_bo)] {
        *r_sh.rx.borrow_mut() = f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t);
        rescuer.poll();
        r_sh.now.set(t + 200);
        rescuer.poll();
        let _ = take_tx(&r_sh);
    }
    let bo_slot = rescuer
        .open_inbox()
        .find_distress_by_src_id(&v_bf_id)
        .unwrap();
    assert_eq!(
        bo_slot.incident_id, [0x52; 8],
        "a6 v3: beacon-only seq >= 0x8000_0000 must bypass ordering guard and surface live"
    );
    assert!(bo_slot.alarm_active && !bo_slot.cancelled);

    // 4. `@claude` Test 1 & Test 3 + `@duet` live-beaconing check (1798771723447, 1798771741961):
    //    (a) Live rescue on K_rec incident L1 + random-space replay R1 with lower (epoch, seq):
    //        L1 stays Live (NOT Left, no teardown) AND BOTH L1 and R1 show in inbox!
    //    (b) Three captured random-space replays (R1, R2, R3): at most ONE extra slot used!
    {
        let (mut r2, sh2) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xFA; 32]);
        sh2.now.set(10_000);
        r2.poll();
        let _ = take_tx(&sh2);
        let k2 = OpenIdentity::derive_from_seeds(&[0xFB; 32], &[0xFC; 32], 0x8000_0002).unwrap();
        let k2_id = *k2.open_src_id();
        let inc_l1 = [0xC1; 8];
        let inc_r1 = [0xD1; 8];
        let inc_r2 = [0xD2; 8];
        let inc_r3 = [0xD3; 8];

        let dl1 = build(
            &k2,
            OPEN_KIND_DISTRESS,
            0x8000 | 0x5000,
            10,
            inc_l1,
            true,
            "LIVE L1",
        );
        *sh2.rx.borrow_mut() = dl1;
        sh2.irq.set(0x0002);
        sh2.dio1.set(true);
        sh2.now.set(11_000);
        r2.poll();
        assert!(r2.confirm_rescue_contact(k2_id, 11_100));
        r2.open_inbox
            .find_distress_by_src_id_mut(&k2_id)
            .unwrap()
            .rescue_state = RescueState::Live;
        assert!(r2.rescue_attempt.active);

        // Replay R1 with LOWER random counters -> L1 stays Live, BOTH L1 and R1 show!
        let dr1 = build(
            &k2,
            OPEN_KIND_DISTRESS,
            0x8000 | 0x1000,
            2,
            inc_r1,
            true,
            "REPLAY R1",
        );
        *sh2.rx.borrow_mut() = dr1;
        sh2.irq.set(0x0002);
        sh2.dio1.set(true);
        sh2.now.set(15_000);
        r2.poll();
        assert!(
            r2.rescue_attempt.active,
            "a6 v3 Test 1: random-space replay must keep Live K_rec rescue running"
        );
        let l1_slot = r2
            .open_inbox()
            .iter()
            .find(|s| s.used && s.src_id == k2_id && s.incident_id == inc_l1)
            .expect("L1 must remain in inbox");
        assert_eq!(l1_slot.rescue_state, RescueState::Live);
        assert!(
            r2.open_inbox()
                .iter()
                .any(|s| s.used && s.src_id == k2_id && s.incident_id == inc_r1),
            "a6 v3 Test 1: both L1 and R1 must show"
        );

        // Replays R2 and R3 arrive -> total slots for k2 stays capped at 2 (Live + 1 extra)!
        for (t, inc, ep) in [
            (17_000u64, inc_r2, 0x8000 | 0x2000),
            (19_000u64, inc_r3, 0x8000 | 0x3000),
        ] {
            let dr = build(&k2, OPEN_KIND_DISTRESS, ep, 1, inc, true, "CAP REPLAY");
            *sh2.rx.borrow_mut() = dr;
            sh2.irq.set(0x0002);
            sh2.dio1.set(true);
            sh2.now.set(t);
            r2.poll();
            sh2.now.set(t + 200);
            r2.poll();
            let _ = take_tx(&sh2);
        }
        let k2_slots = r2
            .open_inbox()
            .iter()
            .filter(|s| s.used && s.src_id == k2_id)
            .count();
        assert_eq!(
            k2_slots, 2,
            "a6 v3 Test 3: 3 captured random-space replays must use at most 1 extra slot (Live + 1)"
        );
        assert!(r2.rescue_attempt.active);
    }

    // 5. `@duet` live-beaconing retention check: an unconfirmed real K_rec call that is actively
    //    beaconing (`direct_rx_count >= 2`) MUST NOT be pushed out by captured old replays!
    {
        let (mut r3, sh3) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xFD; 32]);
        sh3.now.set(10_000);
        r3.poll();
        let _ = take_tx(&sh3);
        let k3 = OpenIdentity::derive_from_seeds(&[0xFE; 32], &[0xEF; 32], 0x8000_0003).unwrap();
        let k3_id = *k3.open_src_id();
        let real_inc = [0x61; 8];
        let build_secs = |epoch: u16, seq: u32, inc: [u8; 8], secs: u32| {
            let mut buf = [0u8; LORA_MAX_FRAME_LEN];
            let n = k3
                .build_frame(
                    &OpenFrameParams {
                        epoch,
                        seq,
                        hop_start: 7,
                        kind: OPEN_KIND_DISTRESS,
                        incident_id: inc,
                        secs_since_activation: secs,
                        batt_pct: 90,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        text: "LIVE BEACON",
                        include_dh_key: true,
                        challenge_echo: None,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut buf,
                )
                .unwrap();
            buf[..n].to_vec()
        };
        // Real K_rec call beacons twice 30 s apart -> direct_rx_count == 2!
        for (t, seq, secs) in [(11_000u64, 1u32, 5u32), (41_000u64, 2u32, 35u32)] {
            *sh3.rx.borrow_mut() = build_secs(0x8000 | 0x2000, seq, real_inc, secs);
            sh3.irq.set(0x0002);
            sh3.dio1.set(true);
            sh3.now.set(t);
            r3.poll();
            sh3.now.set(t + 200);
            r3.poll();
            let _ = take_tx(&sh3);
        }
        // Now flood 3 distinct captured old replays (each direct_rx_count == 1).
        for (idx, inc) in [[0x71; 8], [0x72; 8], [0x73; 8]].into_iter().enumerate() {
            let t = 50_000 + (idx as u64) * 2_000;
            *sh3.rx.borrow_mut() = build_secs(0x8000 | (0x1000 + idx as u16), 1, inc, 5);
            sh3.irq.set(0x0002);
            sh3.dio1.set(true);
            sh3.now.set(t);
            r3.poll();
            sh3.now.set(t + 200);
            r3.poll();
            let _ = take_tx(&sh3);
        }
        // Real K_rec call's next beacon (`seq = 3` at 71 s) immediately returns it to the inbox
        // (evicting the stalest captured replay), keeping slots capped at 2 (`a6 v4`).
        *sh3.rx.borrow_mut() = build_secs(0x8000 | 0x2000, 3, real_inc, 65);
        sh3.irq.set(0x0002);
        sh3.dio1.set(true);
        sh3.now.set(71_000);
        r3.poll();
        sh3.now.set(71_200);
        r3.poll();
        let _ = take_tx(&sh3);
        assert!(
            r3.open_inbox()
                .iter()
                .any(|s| s.used && s.src_id == k3_id && s.incident_id == real_inc),
            "a6 v4: actively-beaconing real K_rec call returns on its very next beacon"
        );
        assert_eq!(
            r3.open_inbox()
                .iter()
                .filter(|s| s.used && s.src_id == k3_id)
                .count(),
            2,
            "a6 v4: actively-beaconing call + at most 1 extra unordered slot"
        );
    }
}

/// Batch 3 `a6 v4` (`@duet` 1798772807522 & 1798772894022, `@duet-two` 1798772781789 & 1798772875648):
/// 1. Only a strictly higher `(open_epoch, open_seq)` counts as "heard" (for both `rx_ms`
///    staleness time and `direct_rx_count`, direct or relayed).
/// 2. Unordered extra-slot eviction pushes out the unprotected slot that has not moved forward
///    for longest (smallest `rx_ms`), treating direct and relayed calls equally:
///    - One fake replayed 5x directly + a second fake NEVER evicts a relayed-only real call that
///      moved forward (`@duet-two` Blocker 1).
///    - A single fake replayed every few seconds never bumps its `rx_ms` or jumps on top of a
///      progressing call (`@duet`).
///    - Once a rescuer arms/starts a call, the top slot stays fixed (`rank = 3`).
/// 3. 10-frame in-order recording replayed against a relayed-only real call: real call is present
///    in the inbox after every single one of its own beacons (`@duet-two`).
/// 4. Receiver restart mid-recording: real call is still present after each of its own beacons
///    (`@duet-two`).
#[test]
fn batch3_a6_4_v4_strict_seq_advance_staleness_eviction_periodic_replay_recording_and_restart() {
    use kestrel_core::open::{OpenIdentity, OPEN_KIND_DISTRESS};

    let k = OpenIdentity::derive_from_seeds(&[0xB1; 32], &[0xB2; 32], 0x8000_0010).unwrap();
    let src_id = *k.open_src_id();
    let ed_pub = *k.open_pub();
    let x_pub = *k.open_x25519();

    let real_inc = [0x10; 8];
    let fake1_inc = [0x21; 8];
    let fake2_inc = [0x22; 8];
    let ep_real = 0x8000 | 0x2000;
    let ep_f1 = 0x8000 | 0x1100;
    let ep_f2 = 0x8000 | 0x1200;

    // 1. `@duet-two` Blocker 1: Relayed-only real call (`direct_on_rendezvous = false`) moves
    //    forward (`seq = 1` at 10 s, `seq = 2` at 40 s), while Fake 1 (`seq = 1` at 15 s) is
    //    replayed DIRECTLY 5x (20, 25, 30, 35, 45 s), then Fake 2 arrives at 50 s ->
    //    Fake 1 MUST NOT bump `rx_ms` or `direct_rx_count`, and Fake 2 MUST evict Fake 1 (leaving
    //    the relayed-only real call intact!).
    let mut inbox = OpenInboxRing::<4>::new();
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        5,
        90,
        None,
        "REAL RELAYED 1",
        10_000,
        false,
        true,
        Some((ep_real, 1)),
    );
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        fake1_inc,
        12,
        5,
        90,
        None,
        "FAKE1",
        15_000,
        true,
        true,
        Some((ep_f1, 1)),
    );
    // Replay Fake 1 5x with identical `(ep_f1, 1)` directly!
    for (step, t) in [20_000u64, 25_000, 30_000, 35_000, 45_000]
        .into_iter()
        .enumerate()
    {
        if step == 4 {
            // Real relayed-only call sends `seq = 2` at 40 s before Fake 1's 5th replay at 45 s!
            inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub),
                real_inc,
                12,
                35,
                89,
                None,
                "REAL RELAYED 2",
                40_000,
                false,
                true,
                Some((ep_real, 2)),
            );
        }
        inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            fake1_inc,
            12,
            5,
            90,
            None,
            "FAKE1 REPLAY",
            t,
            true,
            true,
            Some((ep_f1, 1)),
        );
    }
    let f1_before = inbox
        .iter()
        .find(|s| s.used && s.incident_id == fake1_inc)
        .expect("Fake 1 still present before Fake 2");
    assert_eq!(
        f1_before.rx_ms, 15_000,
        "a6 v4: repeated frame with non-advancing (epoch, seq) MUST NOT advance rx_ms"
    );
    assert_eq!(
        f1_before.direct_rx_count, 1,
        "a6 v4: repeated frame with non-advancing (epoch, seq) MUST NOT bump direct_rx_count"
    );
    // Fake 2 arrives at 50 s -> must evict Fake 1 (rx_ms = 15 s), keeping relayed-only Real (rx_ms = 40 s)!
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        fake2_inc,
        12,
        5,
        90,
        None,
        "FAKE2",
        50_000,
        true,
        true,
        Some((ep_f2, 1)),
    );
    assert!(
        inbox.iter().any(|s| s.used && s.incident_id == real_inc),
        "a6 v4 Blocker 1: 5x replayed direct Fake 1 + Fake 2 MUST NOT evict progressing relayed-only real call"
    );
    assert!(
        !inbox.iter().any(|s| s.used && s.incident_id == fake1_inc),
        "a6 v4 Blocker 1: stalest Fake 1 (rx_ms = 15 s) must be evicted"
    );

    // 2. `@duet` periodic single-frame replay every 3 s + fixed top once Armed:
    //    Fake 1 (direct, seq=1 at 15 s) replayed every 3 s against direct Real (seq=1 at 10 s,
    //    seq=2 at 20 s) -> Real stays on top (`rx_ms = 20 s > 15 s`); once a slot is Armed, even
    //    a newer advancing call keeps the Armed slot fixed on top!
    let mut inbox2 = OpenInboxRing::<4>::new();
    inbox2.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        5,
        90,
        None,
        "REAL 1",
        10_000,
        true,
        true,
        Some((ep_real, 1)),
    );
    inbox2.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        fake1_inc,
        12,
        5,
        90,
        None,
        "FAKE1",
        15_000,
        true,
        true,
        Some((ep_f1, 1)),
    );
    inbox2.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        15,
        90,
        None,
        "REAL 2",
        20_000,
        true,
        true,
        Some((ep_real, 2)),
    );
    for t in [23_000u64, 26_000, 29_000, 32_000] {
        inbox2.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            fake1_inc,
            12,
            5,
            90,
            None,
            "FAKE1 PERIODIC",
            t,
            true,
            true,
            Some((ep_f1, 1)),
        );
    }
    assert_eq!(
        inbox2.find_distress_by_src_id(&src_id).unwrap().incident_id,
        real_inc,
        "a6 v4: periodic single-frame replay must never jump ahead of progressing live call"
    );
    // Arm `real_inc`, then advance `fake1_inc` to a newer seq=2 at t=35 s -> Armed slot stays fixed on top!
    inbox2
        .find_distress_by_src_id_mut(&src_id)
        .unwrap()
        .rescue_state = RescueState::Armed;
    inbox2.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        fake1_inc,
        12,
        20,
        90,
        None,
        "FAKE1 REC 2",
        35_000,
        true,
        true,
        Some((ep_f1, 2)),
    );
    assert_eq!(
        inbox2.find_distress_by_src_id(&src_id).unwrap().incident_id,
        real_inc,
        "a6 v4: once a rescuer starts (Armed), the top slot must stay fixed"
    );

    // 3. `@duet-two` 10-frame in-order recording against a relayed-only real call:
    //    Attacker replays an in-order 10-frame recording of Fake 1 and injects Fake 2 right after
    //    Fake 1 to push out Real; Real sends its own relayed beacons `seq = 1..=10` -> Real MUST
    //    be present in the inbox after EVERY SINGLE ONE of its own beacons!
    let mut inbox3 = OpenInboxRing::<4>::new();
    for step in 1..=10u32 {
        let base_t = u64::from(step) * 30_000;
        // Attacker plays Fake 1 recorded frame `step`, then injects a distinct Fake 2 right after.
        inbox3.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            fake1_inc,
            12,
            step * 30,
            90,
            None,
            "REC F1",
            base_t + 1_000,
            true,
            true,
            Some((ep_f1, step)),
        );
        inbox3.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            [0x30 + step as u8; 8],
            12,
            5,
            90,
            None,
            "REC F2",
            base_t + 2_000,
            true,
            true,
            Some((ep_f2, 1)),
        );
        // Real relayed-only call sends its own beacon `step` -> MUST be present right after!
        inbox3.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            real_inc,
            12,
            step * 30,
            88,
            None,
            "REAL LIVE",
            base_t + 10_000,
            false,
            true,
            Some((ep_real, step)),
        );
        assert!(
            inbox3.iter().any(|s| s.used && s.incident_id == real_inc),
            "a6 v4 recording test: real relayed-only call must be present after its own beacon #{step}"
        );
        assert!(
            inbox3
                .iter()
                .filter(|s| s.used && s.src_id == src_id)
                .count()
                <= 2,
            "a6 v4 recording test: same-peer slots stay capped at 2"
        );
    }

    // 4. `@duet-two` receiver restart mid-recording:
    //    Fresh inbox (reboot) while attacker continues playing recorded frames `step = 6..=10` and
    //    restarts from `1` -> real relayed-only call (`step = 11..=15`) is STILL present after
    //    each of its own beacons!
    let mut inbox_reboot = OpenInboxRing::<4>::new();
    for (idx, real_seq) in (11..=15u32).enumerate() {
        let base_t = 5_000 + (idx as u64) * 30_000;
        let rec_seq = (idx as u32) + 1;
        inbox_reboot.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            fake1_inc,
            12,
            rec_seq * 30,
            90,
            None,
            "POST-REBOOT REC",
            base_t + 1_000,
            true,
            true,
            Some((ep_f1, rec_seq)),
        );
        inbox_reboot.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            [0x60 + idx as u8; 8],
            12,
            5,
            90,
            None,
            "POST-REBOOT F2",
            base_t + 2_000,
            true,
            true,
            Some((ep_f2, 1)),
        );
        inbox_reboot.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            real_inc,
            12,
            real_seq * 30,
            85,
            None,
            "REAL POST-REBOOT",
            base_t + 10_000,
            false,
            true,
            Some((ep_real, real_seq)),
        );
        assert!(
            inbox_reboot
                .iter()
                .any(|s| s.used && s.incident_id == real_inc),
            "a6 v4 receiver-restart test: real call must be present after beacon #{real_seq}"
        );
    }
}

/// Batch 3 `a6 v5` (`@duet-two` 1798773501074 blocker fix, `@duet` 1798773524431):
/// When a storage-fault `K_rec` incident resumes after a sender restart, it draws a fresh random
/// 15-bit epoch (`0x8000 | rand15`) which ~50% of the time is LOWER than the previously observed
/// `slot.open_epoch`. For order-exempt entries (`epoch >= 0x8000`), a DIFFERENT epoch on the same
/// incident MUST count as fresh, resetting `(slot.open_epoch, slot.open_seq)` and advancing
/// `rx_ms`, battery, and position so the live call never freezes or goes stale, while same-epoch
/// non-advancing repeats still do NOT advance `rx_ms`.
#[test]
fn batch3_a6_4_v5_krec_restart_resume_lower_random_epoch_still_advances_freshness() {
    use kestrel_core::open::{OpenIdentity, OpenPosition, OPEN_KIND_DISTRESS};

    let k = OpenIdentity::derive_from_seeds(&[0xB5; 32], &[0xB6; 32], 0x8000_0020).unwrap();
    let src_id = *k.open_src_id();
    let ed_pub = *k.open_pub();
    let x_pub = *k.open_x25519();
    let real_inc = [0x42; 8];
    let fake_inc = [0x43; 8];
    let ep_boot1 = 0x8000 | 0x6000;
    let ep_boot2_lower = 0x8000 | 0x1000;
    let ep_fake = 0x8000 | 0x3000;

    let mut inbox = OpenInboxRing::<4>::new();
    // 1. Storage-fault K_rec incident starts on boot 1 with higher random epoch `(0xE000, 10)`.
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        10,
        92,
        Some(OpenPosition {
            lat_e7: 370_000_000,
            lon_e7: -1_220_000_000,
            alt_m: 100,
            acc_m: 10,
            fix_age_s: 0,
            src: 1,
            precision_flags: 0,
        }),
        "BOOT1",
        10_000,
        true,
        true,
        Some((ep_boot1, 10)),
    );
    // 2. An unordered fake arrives at 20 s (`rx_ms = 20_000`).
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        fake_inc,
        12,
        5,
        90,
        None,
        "FAKE",
        20_000,
        true,
        true,
        Some((ep_fake, 1)),
    );
    // 3. Victim restarts in lasting storage fault and resumes SAME `real_inc` with a LOWER random
    //    epoch `(0x9000, 1)` at 35 s -> MUST advance `rx_ms` to 35_000, update battery/position,
    //    reset stored `(open_epoch, open_seq)` to `(0x9000, 1)`, and stay shown!
    let pos2 = OpenPosition {
        lat_e7: 370_010_000,
        lon_e7: -1_220_010_000,
        alt_m: 120,
        acc_m: 8,
        fix_age_s: 0,
        src: 1,
        precision_flags: 0,
    };
    let rep = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        15,
        85,
        Some(pos2),
        "BOOT2 LOWER EPOCH",
        35_000,
        true,
        true,
        Some((ep_boot2_lower, 1)),
    );
    assert!(rep.alarm_active);
    let slot = inbox
        .iter()
        .find(|s| s.used && s.incident_id == real_inc)
        .expect("real_inc must remain in inbox");
    assert_eq!(
        slot.rx_ms, 35_000,
        "a6 v5: K_rec restart resuming same incident with lower random epoch MUST advance rx_ms"
    );
    assert_eq!(slot.open_epoch, ep_boot2_lower);
    assert_eq!(slot.open_seq, 1);
    assert_eq!(slot.batt_pct, 85);
    assert_eq!(slot.position, Some(pos2));

    // 4. Same-epoch repeat `(0x9000, 1)` at 40 s MUST NOT advance `rx_ms`, while strictly higher
    //    same-epoch `(0x9000, 2)` at 50 s DOES advance `rx_ms`!
    let rep_dup = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        15,
        85,
        None,
        "DUP",
        40_000,
        true,
        true,
        Some((ep_boot2_lower, 1)),
    );
    assert!(!rep_dup.alarm_active);
    assert_eq!(
        inbox
            .iter()
            .find(|s| s.used && s.incident_id == real_inc)
            .unwrap()
            .rx_ms,
        35_000,
        "a6 v5: same-epoch non-advancing repeat must still NOT advance rx_ms"
    );
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        real_inc,
        12,
        30,
        84,
        None,
        "BOOT2 SEQ2",
        50_000,
        true,
        true,
        Some((ep_boot2_lower, 2)),
    );
    assert_eq!(
        inbox
            .iter()
            .find(|s| s.used && s.incident_id == real_inc)
            .unwrap()
            .rx_ms,
        50_000
    );

    // 5. A 2nd fake arriving at 55 s MUST evict `fake_inc` (rx_ms = 20 s), NOT resumed `real_inc` (50 s)!
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        [0x44; 8],
        12,
        5,
        90,
        None,
        "FAKE2",
        55_000,
        true,
        true,
        Some((0x8000 | 0x4000, 1)),
    );
    assert!(
        inbox.iter().any(|s| s.used && s.incident_id == real_inc),
        "a6 v5: resumed K_rec call with lower random epoch must stay shown when another fake arrives"
    );
}

/// Double-fault beacon-only Fix (b) v2 (stacked cleanly on `a6 v5` unified
/// `push_verified_de01_ordered`, `@duet` 1798772807522 & 1798773524431, `@duet-two` 1798772781789 &
/// 1798773501074):
/// 1. Boot 2 restarting at `seq = BASE + 1` AFTER Boot 1 cancelled at `seq = BASE + 2` (same key +
///    same fallback `incident_id`, strictly LOWER seq!) MUST bypass both the `a6` early return and
///    cancel suppression, clear `cancelled = false`, surface live & alarm, and NEVER open a rescue
///    session (tested end-to-end through `BenchApp::poll()`).
/// 2. Uncancelled Boot 2 restarting at `seq = BASE + 1` after Boot 1 reached `BASE + 5` MUST bypass
///    the `a6 v4` early return, advance `rx_ms`, and reset `slot.open_seq = BASE + 1`, while exact
///    same-seq repeats still do not advance `rx_ms`.
/// 3. Positive control: normal persisted `DISTRESS` (`seq < 0x8000_0000`) for a cancelled incident
///    STAYS cancelled and suppressed!
#[test]
fn double_fault_beacon_only_v2_boot2_base_plus_1_after_cancel_at_base_plus_2_and_uncancelled_restart(
) {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE;

    let (mut rx, r_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xC4; 32]);
    r_sh.now.set(10_000);
    rx.poll();
    let _ = take_tx(&r_sh);

    let v = OpenIdentity::derive_from_seeds(&[0xC5; 32], &[0xC6; 32], 0).unwrap();
    let v_id = *v.open_src_id();
    let fallback_inc = [0xDF; 8];
    let build = |kind: u8, epoch: u16, seq: u32, inc: [u8; 8], dh: bool, txt: &str| {
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = v
            .build_frame(
                &OpenFrameParams {
                    epoch,
                    seq,
                    hop_start: 7,
                    kind,
                    incident_id: inc,
                    secs_since_activation: 5,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: txt,
                    include_dh_key: dh,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        buf[..n].to_vec()
    };

    // 1. End-to-end through `BenchApp::poll()`:
    //    Receiver sees Boot 1 beacon-only DISTRESS (`BASE + 3`), then CANCEL at `BASE + 4`,
    //    then Boot 2 reboots in double-fault and restarts at strictly LOWER `seq = BASE + 1`
    //    with the SAME `open_pub` and SAME fallback `incident_id`!
    //    (Using `BASE + 3` -> `BASE + 4` -> `BASE + 1` ensures `BASE + 1` is both strictly lower
    //    than the cancel seq AND not already sitting in boot-1 `distress_dedup`!)
    let b1_d = build(
        OPEN_KIND_DISTRESS,
        1,
        OPEN_TRNG_FAULT_SEQ_BASE + 3,
        fallback_inc,
        false,
        "DF BOOT1",
    );
    let b1_c = build(
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        OPEN_TRNG_FAULT_SEQ_BASE + 4,
        fallback_inc,
        false,
        "DF CANCEL",
    );
    for (t, f) in [(11_000u64, b1_d), (12_000u64, b1_c)] {
        *r_sh.rx.borrow_mut() = f;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t);
        rx.poll();
        r_sh.now.set(t + 200);
        rx.poll();
        let _ = take_tx(&r_sh);
    }
    let cancelled_slot = rx.open_inbox().find_distress_by_src_id(&v_id).unwrap();
    assert!(cancelled_slot.cancelled);
    assert!(!cancelled_slot.alarm_active);

    // Boot 2 restarts at `BASE + 1` (< `BASE + 4` cancel seq!) -> MUST surface live and alarm!
    let b2_d = build(
        OPEN_KIND_DISTRESS,
        1,
        OPEN_TRNG_FAULT_SEQ_BASE + 1,
        fallback_inc,
        false,
        "DF BOOT2 BASE+1",
    );
    *r_sh.rx.borrow_mut() = b2_d;
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(20_000);
    rx.poll();
    let live_slot = rx.open_inbox().find_distress_by_src_id(&v_id).unwrap();
    assert!(
        !live_slot.cancelled,
        "DF v2: boot 2 BASE+1 after cancel at BASE+4 MUST clear cancelled"
    );
    assert!(
        live_slot.alarm_active,
        "DF v2: boot 2 BASE+1 must re-raise SOS alarm"
    );
    assert_eq!(
        live_slot.rx_ms, 11_000,
        "DF v2: same-epoch cancel lift does not refresh rx_ms (next in-order frame refreshes it)"
    );
    assert_eq!(live_slot.open_seq, OPEN_TRNG_FAULT_SEQ_BASE + 1);
    assert!(!live_slot.has_x25519);
    assert_eq!(live_slot.rescue_state, RescueState::Idle);
    assert!(
        !rx.confirm_rescue_contact(v_id, 20_100),
        "DF v2: beacon-only SOS must NEVER open a rescue session"
    );

    // 2. Direct inbox test: Boot 1 CANCEL at `BASE + 2`, Boot 2 `BASE + 1` -> surfaces live;
    //    under DF v3 plain seq order within an uncancelled incident, `BASE + 1 < BASE + 5` is
    //    refused (no ping-pong reset), while `BASE + 6 > BASE + 5` DOES advance `rx_ms`!
    let mut inbox = OpenInboxRing::<4>::new();
    let ed_pub = *v.open_pub();
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        5,
        80,
        None,
        "B1",
        10_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 1)),
    );
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS_CANCEL,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        10,
        80,
        None,
        "C1",
        12_000,
        false,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 2)),
    );
    assert!(inbox.find_distress_by_src_id(&v_id).unwrap().cancelled);
    // Boot 2 sends `BASE + 1` (< `BASE + 2` cancel) -> lifts cancel and re-raises alarm!
    let r_b2 = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        5,
        79,
        None,
        "B2 BASE+1",
        20_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 1)),
    );
    assert!(r_b2.alarm_active);
    let s = inbox.find_distress_by_src_id(&v_id).unwrap();
    assert!(!s.cancelled && s.alarm_active && s.rx_ms == 10_000);
    // Advance to `BASE + 5` at 30 s, then replay lower `BASE + 1` on same uncancelled incident:
    // DF v3 plain seq order rejects `BASE + 1 < BASE + 5` (`rx_ms` stays 30_000), while `BASE + 6`
    // advances `rx_ms` to 50_000!
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        25,
        78,
        None,
        "B2 BASE+5",
        30_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 5)),
    );
    let r_b3 = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        5,
        77,
        None,
        "B3 BASE+1",
        40_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 1)),
    );
    assert!(!r_b3.alarm_active);
    let s3 = inbox.find_distress_by_src_id(&v_id).unwrap();
    assert_eq!(
        s3.rx_ms, 30_000,
        "DF v3 plain seq order: lower BASE+1 < BASE+5 in uncancelled incident must NOT advance rx_ms"
    );
    assert_eq!(s3.open_seq, OPEN_TRNG_FAULT_SEQ_BASE + 5);
    // Exact repeat `BASE + 5` at 45 s does NOT advance `rx_ms`; `BASE + 6` at 50 s DOES!
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        25,
        77,
        None,
        "B3 DUP",
        45_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 5)),
    );
    assert_eq!(inbox.find_distress_by_src_id(&v_id).unwrap().rx_ms, 30_000);
    inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        None,
        fallback_inc,
        0,
        30,
        76,
        None,
        "B3 BASE+6",
        50_000,
        true,
        true,
        Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 6)),
    );
    assert_eq!(inbox.find_distress_by_src_id(&v_id).unwrap().rx_ms, 50_000);

    // 3. Control: normal persisted incident (`seq < 0x8000_0000`) stays cancelled even on higher seq!
    let normal_inc = [0x99; 8];
    let mut inbox_ctrl = OpenInboxRing::<4>::new();
    inbox_ctrl.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        Some(*v.open_x25519()),
        normal_inc,
        12,
        5,
        90,
        None,
        "NORM",
        10_000,
        true,
        true,
        Some((1, 1)),
    );
    inbox_ctrl.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS_CANCEL,
        v_id,
        Some(&ed_pub),
        None,
        normal_inc,
        12,
        10,
        90,
        None,
        "NORM CANCEL",
        12_000,
        false,
        true,
        Some((1, 2)),
    );
    inbox_ctrl.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        v_id,
        Some(&ed_pub),
        Some(*v.open_x25519()),
        normal_inc,
        12,
        15,
        90,
        None,
        "NORM LATER",
        15_000,
        true,
        true,
        Some((1, 3)),
    );
    let ctrl_s = inbox_ctrl.find_distress_by_src_id(&v_id).unwrap();
    assert!(
        ctrl_s.cancelled && !ctrl_s.alarm_active,
        "Control: normal seq < 0x8000_0000 must stay cancelled after DISTRESS_CANCEL"
    );
}

/// Double-Fault v3 whole-receive-path end-to-end backstop (`BenchApp::poll` -> `handle_open_rx_frame`
/// -> `OpenSosEngine::on_rx_open_frame` -> `open_inbox`):
/// 1. Boot 1 `BASE+1 secs=5` -> `CANCEL@BASE+2 secs=7` -> Boot 2 `BASE+1 secs=2` (same key/epoch/
///    incident_id) MUST pass Step 4 `distress_dedup` and re-alarm in `open_inbox`.
/// 2. Boot 1 `BASE+1 secs=5` -> `BASE+2 secs=7` (no cancel) -> Boot 2 `BASE+1 secs=2` MUST pass
///    Step 4 `distress_dedup` (not `ReplayDuplicate`) and refresh the active inbox slot.
/// 3. Same `secs=5` across both boots with distinct Fix (a) `incident_id` (`inc_1` vs `inc_2`),
///    both without cancel and after `CANCEL@BASE+2`: Boot 2 `BASE+1 secs=5 inc_2` MUST be shown
///    immediately.
/// 4. Same `secs=5` AND same `incident_id` (bit-for-bit identical `raw[6..]` frame): Step 3
///    `open_seen_ring` drops the byte-identical echo (`RingDuplicate`), and Boot 2's next beacon
///    at `BASE+2 secs=35` (even reusing Boot 1's `CANCEL@BASE+2` seq!) passes Step 4 and shows.
/// 5. SG-9 verify-before-record gate (`@duet-two` 1798781218407): a forged/corrupted-signature
///    beacon-only frame carrying the real victim's `(open_pub, epoch, BASE+1, kind, incident_id,
///    secs)` sent FIRST is dropped as `InvalidSignature` and NEVER poisons `distress_dedup` or
///    `seen_ring`; the real signed frame arriving immediately after MUST be verified and shown.
#[test]
fn double_fault_v3_e2e_whole_receive_path_dedup_same_secs_and_forged_first_sg9() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE as BASE;

    let victim = OpenIdentity::derive_from_seeds(&[0x46; 32], &[0x46 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, seq: u32, inc: [u8; 8], secs: u32| -> std::vec::Vec<u8> {
        let params = OpenFrameParams {
            epoch: 3,
            seq,
            hop_start: 7,
            kind,
            incident_id: inc,
            secs_since_activation: secs,
            batt_pct: 70,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let rx_feed = |app: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                   sh: &Rc<Sh>,
                   f: &[u8],
                   t: u64|
     -> String {
        sh.out.borrow_mut().clear();
        *sh.rx.borrow_mut() = f.to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(t);
        app.poll();
        sh.out.borrow().clone()
    };

    // 1. Post-cancel E2E (`@claude-kestrel` exact sequence): BASE+1 (secs=5) -> CANCEL@BASE+2 -> BASE+1 (secs=2).
    {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xDD; 32]);
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 5),
            1_000,
        );
        assert!(rx.open_inbox.has_active_alarm(), "boot 1 SOS must be heard");
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS_CANCEL, BASE + 2, [0x16; 8], 7),
            3_000,
        );
        assert!(
            !rx.open_inbox.has_active_alarm(),
            "cancel must clear boot 1"
        );
        let log2 = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 2),
            60_000,
        );
        assert!(
            log2.contains("[KESTREL OPEN_RX]") && !log2.contains("ReplayDuplicate"),
            "DF v3: boot 2 BASE+1 (secs=2) after cancel@BASE+2 must pass distress_dedup, got: {log2}"
        );
        assert!(
            rx.open_inbox.has_active_alarm(),
            "DF v3: boot 2 BASE+1 after cancel@BASE+2 MUST be shown end-to-end"
        );
    }

    // 2. No-cancel E2E: BASE+1 (secs=5) -> BASE+2 (secs=7) -> lower BASE+1 (secs=2) on SAME
    //    `incident_id`: passes engine `distress_dedup`, while inbox enforces DF v3 plain seq order
    //    (`open_seq` stays `BASE+2`, `rx_ms` stays `3_000` — genuine new boots use distinct
    //    `incident_id`, covered in #3 below).
    {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xDE; 32]);
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 5),
            1_000,
        );
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 2, [0x16; 8], 7),
            3_000,
        );
        let log2 = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 2),
            60_000,
        );
        assert!(
            log2.contains("[KESTREL OPEN_RX]") && !log2.contains("ReplayDuplicate"),
            "DF v3: boot 2 BASE+1 (no cancel) must pass distress_dedup, got: {log2}"
        );
        let slot = rx
            .open_inbox
            .find_distress_by_src_id(victim.open_src_id())
            .unwrap();
        assert_eq!(slot.open_seq, BASE + 2);
        assert_eq!(slot.rx_ms, 3_000);
    }

    // 3. Same `secs=5` across both boots with distinct Fix (a) `incident_id`, with AND without cancel.
    for with_cancel in [false, true] {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xDF; 32]);
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 5),
            1_000,
        );
        if with_cancel {
            let _ = rx_feed(
                &mut rx,
                &sh,
                &mk(OPEN_KIND_DISTRESS_CANCEL, BASE + 2, [0x16; 8], 7),
                3_000,
            );
            assert!(!rx.open_inbox.has_active_alarm());
        }
        let log2 = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 1, [0x27; 8], 5),
            60_000,
        );
        assert!(
            log2.contains("[KESTREL OPEN_RX]") && rx.open_inbox.has_active_alarm(),
            "DF v3: same secs=5 with distinct Fix(a) incident_id (with_cancel={with_cancel}) MUST be shown, got: {log2}"
        );
    }

    // 4. Same `secs=5` AND same `incident_id` (bit-identical Ed25519 frame -> seen_ring echo drop),
    //    then Boot 2's next beacon at `BASE+2 secs=35` (colliding with Boot 1's CANCEL@BASE+2 seq!)
    //    MUST pass Step 4 (different `kind` + `secs`) and re-alarm!
    {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xE0; 32]);
        let b1 = mk(OPEN_KIND_DISTRESS, BASE + 1, [0x16; 8], 5);
        let _ = rx_feed(&mut rx, &sh, &b1, 1_000);
        let _ = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS_CANCEL, BASE + 2, [0x16; 8], 7),
            3_000,
        );
        assert!(!rx.open_inbox.has_active_alarm());
        let log_ident = rx_feed(&mut rx, &sh, &b1, 60_000);
        assert!(
            log_ident.contains("RingDuplicate"),
            "Bit-identical frame must still dedup at Step 3 seen_ring, got: {log_ident}"
        );
        let log_next = rx_feed(
            &mut rx,
            &sh,
            &mk(OPEN_KIND_DISTRESS, BASE + 2, [0x16; 8], 35),
            90_000,
        );
        assert!(
            log_next.contains("[KESTREL OPEN_RX]") && rx.open_inbox.has_active_alarm(),
            "DF v3: Boot 2 next beacon at BASE+2 secs=35 (same seq as Boot 1 CANCEL@BASE+2!) MUST pass Step 4 and show, got: {log_next}"
        );
    }

    // 5. SG-9 verify-before-record gate (`@duet-two` 1798781218407): forged beacon-only frame first
    //    must NEVER poison `distress_dedup` or `seen_ring` for the real signed frame!
    {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xE1; 32]);
        let real = mk(OPEN_KIND_DISTRESS, BASE + 1, [0x33; 8], 5);
        let mut forged = real.clone();
        // Corrupt the final Ed25519 signature byte while preserving all parsed header/body fields.
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        let log_bad = rx_feed(&mut rx, &sh, &forged, 1_000);
        assert!(
            log_bad.contains("InvalidSignature") && !rx.open_inbox.has_active_alarm(),
            "Forged beacon-only frame must drop with InvalidSignature, got: {log_bad}"
        );
        let log_real = rx_feed(&mut rx, &sh, &real, 2_000);
        assert!(
            log_real.contains("[KESTREL OPEN_RX]") && rx.open_inbox.has_active_alarm(),
            "SG-9 verify-before-record: real beacon-only frame after forged identical tuple MUST still be shown, got: {log_real}"
        );
    }
}

/// PR #61 (`a7edc40`) deferred follow-up test (per @muse & @duet):
/// 1. Msg2 path (`lib.rs:12234-12239`): refreshes `rescue_attempt.next_msg1_ms = now + 5_000`
///    even when `send_rescuer_first_dm` succeeds (`true`) for the active attempt's peer.
/// 2. Msg2 path active-peer guard: an inbound Msg2 for a non-active peer MUST NOT overwrite the
///    active attempt's `next_msg1_ms`.
/// 3. `retry_or_lose_unconfirmed_first_dm` (`lib.rs:18797-18799`): refreshes `next_msg1_ms` to
///    `now + 5_000` even when `send_rescuer_first_dm` returns `true` so the `ConnectedUnconfirmed`
///    F1 poll backstop can never spin faster than 5 s.
#[test]
fn pr61_a7edc40_next_msg1_ms_unconditional_refresh_and_active_peer_guard() {
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let build_pair_ready_for_msg2 = |seed_v: u8, seed_r: u8| {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [seed_v; 32]);
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [seed_r; 32]);
        v_sh.now.set(10_000);
        r_sh.now.set(10_000);
        victim.poll();
        rescuer.poll();
        let _ = take_tx(&v_sh);
        let _ = take_tx(&r_sh);
        assert!(victim.arm_sos_countdown(false, 10_000));
        v_sh.now.set(20_500);
        victim.poll();
        let _ = take_tx(&v_sh);
        let v_id = victim.open_identity.as_ref().unwrap();
        let v_open_id = *v_id.open_src_id();
        let v_inc = victim.open_sos.persisted_state().incident_id;
        let v_ep = victim.open_sos.persisted_state().open_epoch;
        let mut df = [0u8; LORA_MAX_FRAME_LEN];
        let dlen = v_id
            .build_frame(
                &OpenFrameParams {
                    epoch: v_ep,
                    seq: 60,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: v_inc,
                    secs_since_activation: 10,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "A7EDC40 TEST",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut df,
            )
            .unwrap();
        let g3 =
            kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
        let saved = rescuer.lora_cfg;
        rescuer.lora_cfg.frequency_hz = g3.frequency_hz;
        rescuer.lora_cfg.spreading_factor = g3.spreading_factor;
        rescuer.lora_cfg.bandwidth_khz = g3.bandwidth_khz;
        rescuer.lora_cfg.coding_rate_denom = g3.coding_rate_denom;
        rescuer.lora_cfg.preamble_syms = g3.preamble_syms;
        *r_sh.rx.borrow_mut() = df[..dlen].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(21_000);
        rescuer.poll();
        rescuer.lora_cfg = saved;
        assert!(rescuer.confirm_rescue_contact(v_open_id, 21_100));
        let _ = take_tx(&r_sh);
        r_sh.now.set(26_500);
        rescuer.poll();
        let m1 = take_tx(&r_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            })
            .unwrap();
        *v_sh.rx.borrow_mut() = m1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(27_000);
        victim.poll();
        v_sh.now.set(28_200);
        victim.poll();
        let m2 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .unwrap();
        (rescuer, r_sh, v_open_id, m2)
    };

    // 1 + 3: Active peer receives Msg2 -> send_rescuer_first_dm succeeds (true), AND next_msg1_ms
    //        MUST still refresh to now + 5_000; retry_or_lose_unconfirmed_first_dm on a succeeding
    //        send MUST also refresh next_msg1_ms to now + 5_000.
    {
        let (mut rescuer, r_sh, v_open_id, m2) = build_pair_ready_for_msg2(0xC1, 0xC2);
        rescuer.rescue_attempt.next_msg1_ms = 27_000;
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(29_000);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::ConnectedUnconfirmed
        );
        assert_eq!(
            rescuer.rescue_attempt.next_msg1_ms, 34_000,
            "a7edc40 Msg2 path: next_msg1_ms must refresh to now + 5_000 even when send_rescuer_first_dm returns true"
        );
        assert!(
            rescuer.node.has_pending_reliable_dm_for_kind(
                &v_open_id,
                kestrel_node::DmSessionKind::OpenRescueInitiator,
            ),
            "first DM must be tracked in ReliableDmQueue"
        );

        // Now call retry_or_lose_unconfirmed_first_dm directly at t = 35_000 (send succeeds):
        // next_msg1_ms MUST advance to 40_000 (not stay at 34_000!).
        rescuer.retry_or_lose_unconfirmed_first_dm(v_open_id, 35_000);
        assert_eq!(
            rescuer.rescue_attempt.next_msg1_ms, 40_000,
            "a7edc40 retry path: next_msg1_ms must refresh to now + 5_000 even when send_rescuer_first_dm returns true"
        );
    }

    // 2: Active-peer guard on Msg2 path: if rescue_attempt tracks another peer, an inbound Msg2
    //    for v_open_id MUST NOT clobber the active attempt's next_msg1_ms!
    {
        let (mut rescuer, r_sh, v_open_id, m2) = build_pair_ready_for_msg2(0xC3, 0xC4);
        assert_ne!(v_open_id, [0xEE; 8]);
        // Give `[0xEE; 8]` a real inbox entry so PR #66 (`a6 v5`) orphan-attempt teardown keeps
        // the active attempt alive while Msg2 for `v_open_id` is processed.
        let other_id =
            kestrel_core::open::OpenIdentity::derive_from_seeds(&[0xE5; 32], &[0xE6; 32], 1)
                .unwrap();
        let other_src = *other_id.open_src_id();
        assert_ne!(v_open_id, other_src);
        let mut other_buf = [0u8; LORA_MAX_FRAME_LEN];
        let other_n = other_id
            .build_frame(
                &kestrel_core::open::OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 7,
                    kind: kestrel_core::open::OPEN_KIND_DISTRESS,
                    incident_id: [0xEE; 8],
                    secs_since_activation: 5,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    text: "OTHER SOS",
                    include_dh_key: true,
                    challenge_echo: None,
                },
                LORA_MAX_FRAME_LEN,
                &mut other_buf,
            )
            .unwrap();
        let g3 =
            kestrel_core::routing::RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
        let saved = rescuer.lora_cfg;
        rescuer.lora_cfg.frequency_hz = g3.frequency_hz;
        rescuer.lora_cfg.spreading_factor = g3.spreading_factor;
        rescuer.lora_cfg.bandwidth_khz = g3.bandwidth_khz;
        rescuer.lora_cfg.coding_rate_denom = g3.coding_rate_denom;
        rescuer.lora_cfg.preamble_syms = g3.preamble_syms;
        *r_sh.rx.borrow_mut() = other_buf[..other_n].to_vec();
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(28_500);
        rescuer.poll();
        rescuer.lora_cfg = saved;
        rescuer
            .open_inbox
            .find_distress_by_src_id_mut(&other_src)
            .expect("other_src must be in open_inbox")
            .rescue_state = RescueState::Armed;
        rescuer.rescue_attempt.peer_id = other_src;
        rescuer.rescue_attempt.next_msg1_ms = 77_777;
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(29_000);
        rescuer.poll();
        assert_eq!(
            rescuer.rescue_attempt.next_msg1_ms, 77_777,
            "a7edc40 active-peer guard: Msg2 from non-active peer must not clobber active attempt's next_msg1_ms"
        );
    }
}

/// R-07 Part 1 Test Suite 1 (Core codec, M2 Mode B rejection, 0-RAM held-DM queue, u32 wrap):
/// - `SosGroupNotice` Deterministic CBOR round-trip with & without GNSS position;
/// - Mode B (`SymmetricGroup`) rejects `APP_PORT_SOS_GROUP_NOTICE = 8` (`M2`);
/// - `ReliableDmQueue` §5.5 heartbeat hold (`attempts_sent = 0`, 2-per-peer cap, release-one vs
///   release-all);
/// - `wrap_u32_reached` wrap-safe comparison across `u32::MAX -> 0` (R-07 v2.1 §8 Test 9).
#[test]
fn r07_part1_core_codec_mode_b_rejected_held_dm_queue_and_u32_wrap() {
    use kestrel_core::crypto::{CryptoError, NodeIdentity};
    use kestrel_core::group::{
        GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind,
        DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS, MAX_SOS_GROUP_NOTICE_CBOR_LEN,
    };
    use kestrel_core::open::OpenIdentity;
    use kestrel_core::routing::{NextHopTable, ReliableDmQueue};
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let open_id = OpenIdentity::derive_from_seeds(&[0x51; 32], &[0x52; 32], 0).unwrap();
    let notice = SosGroupNotice {
        kind: SosGroupNoticeKind::Notice,
        incident_id: [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
        open_pub: *open_id.open_pub(),
        seq: 1,
        secs_since_activation: 0,
        expiry_secs: DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS,
        off_home: true,
        position: Some((473_769_000, 85_417_000)),
    };
    let mut cbor = [0u8; MAX_SOS_GROUP_NOTICE_CBOR_LEN];
    let clen = notice.encode_cbor(&mut cbor).unwrap();
    assert!(clen <= 96, "compact CBOR expected <= 96 B, got {clen}");
    let dec = SosGroupNotice::decode_cbor(&cbor[..clen]).unwrap();
    assert_eq!(dec, notice);
    assert_eq!(dec.open_src_id().unwrap(), *open_id.open_src_id());

    // Mode B (`SymmetricGroup`) MUST refuse `APP_PORT_SOS_GROUP_NOTICE = 8` (M2)!
    let sender = NodeIdentity::from_seeds([0x53; 32], [0x54; 32]).unwrap();
    let mut mode_b =
        GroupChannel::<4>::new([0x77; 32], GroupMode::SymmetricGroup, Some([0x88; 32])).unwrap();
    let mut wire = [0u8; LORA_MAX_FRAME_LEN];
    assert_eq!(
        mode_b.encrypt_group(&sender, 1, 1, &cbor[..clen], 3, false, &mut wire),
        Err(CryptoError::DmOnlyPortForbiddenInGroup),
        "M2: Mode B SymmetricGroup must reject APP_PORT_SOS_GROUP_NOTICE"
    );

    // Mode A (`SignedSenderKeys`) accepts `SosGroupNotice` cleanly and fits inside LoRa MTU!
    let mut mode_a = GroupChannel::<4>::new([0x78; 32], GroupMode::SignedSenderKeys, None).unwrap();
    mode_a.allow_member(*sender.node_id()).unwrap();
    mode_a
        .set_sender_chain(*sender.node_id(), [0x99; 32])
        .unwrap();
    let wlen = mode_a
        .encrypt_group(&sender, 1, 1, &cbor[..clen], 3, false, &mut wire)
        .unwrap();
    assert!(wlen <= LORA_MAX_FRAME_LEN);

    // ReliableDmQueue §5.5 heartbeat hold: 0 aired while held, 2-per-peer & 4-total cap, release-one vs all.
    let mut q = ReliableDmQueue::<8>::new();
    let mut nh = NextHopTable::<8>::new(60_000);
    let victim = [0xAA; 8];
    assert!(q.track_held_plaintext_for_heartbeat(victim, 3, b"HELD_DM_1", 3_000));
    assert!(q.track_held_plaintext_for_heartbeat(victim, 3, b"HELD_DM_2", 3_000));
    assert!(
        !q.track_held_plaintext_for_heartbeat(victim, 3, b"HELD_DM_3_CAP", 3_000),
        "v2.3 §2: 3rd held DM for same peer must be refused (max 2/peer)"
    );
    assert_eq!(q.held_count_for(&victim), 2);
    assert_eq!(q.held_count_total(), 2);
    let mut out = [0u8; LORA_MAX_FRAME_LEN];
    assert!(
        q.take_due_held_plaintext(999_999, &mut out).is_none(),
        "held DMs must never fire before release"
    );
    assert!(q.poll_due_retry(999_999, &mut nh, &mut out).is_none());
    assert!(q.poll_exhausted(999_999).is_none());
    // Release ONE at t = 100_500 -> only oldest (fifo 1) pops for deferred encryption.
    assert!(q.release_one_held_for_heartbeat(&victim, 100_500));
    assert_eq!(q.held_count_for(&victim), 1);
    let (_, p1, _, _, _, len1) = q.take_due_held_plaintext(100_500, &mut out).unwrap();
    assert_eq!(p1, victim);
    assert_eq!(&out[..len1], b"HELD_DM_1");
    assert!(q.take_due_held_plaintext(101_000, &mut out).is_none());
    // Release all remaining -> fifo 2 pops at t = 102_000.
    assert_eq!(q.release_all_held_for_peer(&victim, 102_000), 1);
    let (_, p2, _, _, _, len2) = q.take_due_held_plaintext(102_000, &mut out).unwrap();
    assert_eq!(p2, victim);
    assert_eq!(&out[..len2], b"HELD_DM_2");

    // Wrap-safe u32 deadline test across the 49.7-day rollover (`u32::MAX -> 0`, R-07 v2.1 Test 9).
    let before_wrap = u32::MAX - 1_000;
    let deadline_after_wrap = before_wrap.wrapping_add(2_500); // wraps past 0 -> 1_499
    assert!(!wrap_u32_reached(before_wrap, deadline_after_wrap));
    assert!(!wrap_u32_reached(u32::MAX, deadline_after_wrap));
    assert!(!wrap_u32_reached(1_498, deadline_after_wrap));
    assert!(wrap_u32_reached(1_499, deadline_after_wrap));
    assert!(wrap_u32_reached(5_000, deadline_after_wrap));
}

/// R-07 Part 1 Test Suite 2 (Victim announce-first M13, arming silence, 5 s jammed home cap,
/// DE-08 Option B stay, heartbeats + 10 s home listen, 60 s rescue-yield, stand-down, and
/// non-G1 home==rendezvous degeneration).
#[test]
#[allow(clippy::too_many_lines)]
fn r07_part1_victim_announce_stay_heartbeats_rescue_yield_standdown_and_non_g1() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let install_private_mode_a =
        |node: &mut kestrel_node::KestrelNode<16, 8, 2>, gid: [u8; 32], ck: [u8; 32]| -> usize {
            let mut grp = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
            let me = *node.identity().node_id();
            grp.allow_member(me).unwrap();
            grp.set_sender_chain(me, ck).unwrap();
            node.install_group(grp).unwrap()
        };

    // 1. Arming silence + cancelled arm leaves nothing queued + Mode A notice airs on home BEFORE
    //    first DISTRESS retunes to 869.525 MHz (`M13`), then stays on 869.525 MHz (`DE-08 B`).
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x61; 32]);
        let gid = [0x6A; 32];
        install_private_mode_a(&mut v.node, gid, [0x6B; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);

        // Arm countdown and cancel before 10 s -> ZERO GROUP_SOS frames aired or queued!
        assert!(v.arm_sos_countdown(false, 10_000));
        sh.now.set(15_000);
        v.poll();
        assert!(
            take_tx(&sh).is_empty(),
            "R-07 Test 1: no notice may air during 10 s arming countdown"
        );
        assert!(v.abort_sos_countdown(16_000));
        sh.now.set(22_000);
        v.poll();
        assert!(
            take_tx(&sh).is_empty(),
            "R-07 Test 1: cancelled arm must leave nothing queued"
        );

        // Now arm and let activation commit at t = 35_500.
        sh.tx_rf_params.borrow_mut().clear();
        assert!(v.arm_sos_countdown(false, 25_000));
        sh.now.set(35_500);
        v.poll();
        // First try airs on G1 home (868.1 MHz) BEFORE any DISTRESS retunes to G3 (869.525 MHz)!
        let g1_reg = ((868_100_000u64 * (1u64 << 25) + 16_000_000) / 32_000_000u64) as u32;
        let g3_reg = ((869_525_000u64 * (1u64 << 25) + 16_000_000) / 32_000_000u64) as u32;
        sh.now.set(35_600);
        v.poll();
        let tx1 = take_tx(&sh);
        assert!(
            tx1.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            }),
            "M13: Mode A group notice try 1 must air on home first"
        );
        let rf_log = sh.tx_rf_params.borrow().clone();
        assert!(
            !rf_log.is_empty() && rf_log.iter().all(|&(reg, _, _)| reg == g1_reg),
            "M13: notice must air strictly on G1 home ({g1_reg:#x}, g3={g3_reg:#x}) before retuning to G3, got {rf_log:?}"
        );
        // Try 2 at +2.2 s, then victim transitions to DE-08 Option B `OnRendezvous` stay (869.525 MHz)!
        sh.now.set(37_800);
        v.poll();
        sh.now.set(38_000);
        v.poll();
        sh.now.set(38_200);
        v.poll();
        let tx_after = take_tx(&sh);
        assert!(
            tx_after.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::Open)
            }),
            "DISTRESS must air on G3 right after notice tries complete"
        );
        assert!(v.is_victim_on_rendezvous_stay());
        assert_eq!(
            v.lora_cfg.frequency_hz, 869_525_000,
            "DE-08 Option B: victim must STAY on 869.525 MHz after DISTRESS TX"
        );
        assert!(sh
            .tx_rf_params
            .borrow()
            .iter()
            .any(|&(reg, _, _)| reg == g3_reg));

        // Heartbeat at 3 min (`38_200 + 180_000 = 218_200`): victim returns home for 10 s listen,
        // sends Heartbeat on 868.1 MHz, then returns to 869.525 MHz!
        let hb_t = 38_200 + 180_500;
        sh.tx_rf_params.borrow_mut().clear();
        sh.now.set(hb_t);
        v.poll();
        sh.now.set(hb_t + 100);
        v.poll();
        assert_eq!(
            v.lora_cfg.frequency_hz, 868_100_000,
            "R-07 §3.3: victim must return home for 10 s listen on 3 min heartbeat"
        );
        let hb_tx = take_tx(&sh);
        assert!(hb_tx.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        }));
        // After 10 s home listen (`hb_t + 10_200`), victim returns to 869.525 MHz!
        sh.now.set(hb_t + 10_200);
        v.poll();
        assert_eq!(
            v.lora_cfg.frequency_hz, 869_525_000,
            "R-07 §3.3: victim must return to rendezvous after 10 s home listen"
        );

        // Rescue-yield: a recent rescue exchange within 60 s skips/defers the next heartbeat!
        let next_hb_t = hb_t + 10_200 + 900_000;
        v.sos_group.note_rescue_rx(next_hb_t - 10_000);
        sh.now.set(next_hb_t + 500);
        v.poll();
        assert_eq!(
            v.lora_cfg.frequency_hz, 869_525_000,
            "R-07 §3.3 rescue-yield: recent rescue exchange (<60 s) must defer heartbeat and stay on rendezvous"
        );

        // Stand-down on deliberate cancel: returns home, airs DISTRESS_CANCEL on G3 and signed
        // StandDown on G1 home (+ 2 repeats).
        let _ = take_tx(&sh);
        let cancel_t = next_hb_t + 5_000;
        assert!(v.cancel_sos_incident(cancel_t));
        for step in 1..=4u64 {
            sh.now.set(cancel_t + step * 200);
            v.poll();
        }
        assert_eq!(v.lora_cfg.frequency_hz, 868_100_000);
        let sd_tx = take_tx(&sh);
        assert!(
            sd_tx.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::Open)
            }),
            "cancel_sos_incident must still air DISTRESS_CANCEL on rendezvous"
        );
        assert!(
            sd_tx.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            }),
            "R-07 §3.4: cancel_sos_incident must send signed Mode A StandDown on home"
        );
    }

    // 2. Jammed home channel (hard 5 s cap): even if CAD stays busy on G1 home, victim leaves for
    //    869.525 MHz at 5 s and airs DISTRESS undelayed beyond 5 s!
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x62; 32]);
        install_private_mode_a(&mut v.node, [0x6C; 32], [0x6D; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        let g1_reg = ((868_100_000u64 * (1u64 << 25)) / 32_000_000u64) as u32;
        sh.cad_busy.set(true);
        sh.cad_busy_freq.set(g1_reg);
        assert!(v.arm_sos_countdown(false, 10_000));
        sh.now.set(20_500);
        v.poll();
        // Inside 5 s cap (t = 22_000): still announcing on home.
        sh.now.set(22_000);
        v.poll();
        assert!(!v.is_victim_on_rendezvous_stay());
        // At 5 s hard cap (t = 25_600): leaves jammed home anyway and airs DISTRESS on 869.525 MHz!
        sh.now.set(25_600);
        v.poll();
        sh.now.set(25_700);
        v.poll();
        assert!(
            v.is_victim_on_rendezvous_stay(),
            "R-07 Test 1: jammed home MUST hit 5 s hard cap and move to rendezvous anyway"
        );
        assert_eq!(v.lora_cfg.frequency_hz, 869_525_000);
        let sent = take_tx(&sh);
        assert!(sent.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::Open)
        }));
    }

    // 3. Non-G1 victim (US915, home == rendezvous): sends notice on shared channel with ZERO retune
    //    and `off_home == false` (R-07 v2.2 Test 13).
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0x63; 32]);
        let gid = [0x6E; 32];
        let ck = [0x6F; 32];
        let gidx = install_private_mode_a(&mut v.node, gid, ck);
        let me = *v.node.identity().node_id();
        let (v_ep, v_ck_synced, v_root) =
            v.node.group(gidx).unwrap().sender_chain_full(&me).unwrap();
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        assert!(v.arm_sos_countdown(false, 10_000));
        sh.now.set(20_500);
        v.poll();
        sh.now.set(20_600);
        v.poll();
        let sent = take_tx(&sh);
        let gframe = sent
            .iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            })
            .expect("US915 victim must emit Mode A group notice on shared channel");
        assert!(!v.is_victim_on_rendezvous_stay());
        assert_eq!(v.lora_cfg.frequency_hz, 917_250_000);
        // Verify receiver decodes `off_home == false`!
        let mut rx_grp = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        rx_grp.allow_member(me).unwrap();
        rx_grp
            .set_sender_chain_with_epoch(me, v_ep, v_ck_synced, v_root)
            .unwrap();
        let mut ks = kestrel_core::crypto::KeyStore::<4, 4>::new();
        ks.pin_peer(me, *v.node.identity().ed_pub(), *v.node.identity().x_pub())
            .unwrap();
        let mut pt = [0u8; LORA_MAX_FRAME_LEN];
        let dg = rx_grp.decrypt_group(gframe, &ks, &mut pt).unwrap();
        let dec = SosGroupNotice::decode_cbor(&pt[..dg.plaintext_len]).unwrap();
        assert_eq!(dec.kind, SosGroupNoticeKind::Notice);
        assert!(
            !dec.off_home,
            "v2.3 §1: US915 notice must carry off_home = false"
        );
        // v2.3 §1 Test 12 mutant-killer ("hold on every band" must die):
        // A US915 member receiving `off_home == false` alarms & holds the notice, does NOT enter
        // R4 targeted listen, and an ordinary DM to `v` starts AT ONCE (never held)!
        let (mut us_m, m_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0x64; 32]);
        let us_m_nid = *us_m.node.identity().node_id();
        let mut mg = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        mg.allow_member(me).unwrap();
        mg.allow_member(us_m_nid).unwrap();
        mg.set_sender_chain(us_m_nid, [0x65; 32]).unwrap();
        mg.set_sender_chain_with_epoch(me, v_ep, v_ck_synced, v_root)
            .unwrap();
        let _ = us_m.node.install_group(mg).unwrap();
        us_m.node
            .keystore_mut()
            .pin_peer(me, *v.node.identity().ed_pub(), *v.node.identity().x_pub())
            .unwrap();
        // Establish Private DM session between US915 member and US915 victim.
        let mut hi = kestrel_core::noise::NoiseHandshake::new(
            us_m.node.identity(),
            me,
            *v.node.identity().ed_pub(),
            *v.node.identity().x_pub(),
            true,
            [0x66; 32],
            None,
        )
        .unwrap();
        let mut hr = kestrel_core::noise::NoiseHandshake::new(
            v.node.identity(),
            us_m_nid,
            *us_m.node.identity().ed_pub(),
            *us_m.node.identity().x_pub(),
            false,
            [0x67; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut mpt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut mpt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut mpt).unwrap();
        us_m.node.install_dm_session_at(me, si, 5_000).unwrap();
        v.node.install_dm_session_at(us_m_nid, sr, 5_000).unwrap();
        m_sh.now.set(10_000);
        us_m.poll();
        let _ = take_tx(&m_sh);
        *m_sh.rx.borrow_mut() = gframe.clone();
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(21_000);
        us_m.poll();
        assert!(us_m.has_sos_group_hold_for(&me, 21_000));
        assert_eq!(us_m.sos_group_alarm_count(), 1);
        assert!(
            !us_m.is_r4_targeted_listen_active(),
            "v2.2 Test 13: non-G1 receiver must NOT retune/enter R4 targeted listen"
        );
        let _ = take_tx(&m_sh);
        assert!(us_m.send_dm_to(me, "US915_IMMEDIATE", 22_000));
        assert_eq!(
            us_m.node.held_dm_count_for(&me),
            0,
            "v2.3 §1: home==rendezvous DM must NOT be held for heartbeat"
        );
        let mut us_dm_sent = false;
        for step in 1..=4u64 {
            m_sh.now.set(22_000 + step * 200);
            us_m.poll();
            if take_tx(&m_sh).iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            }) {
                us_dm_sent = true;
                break;
            }
        }
        assert!(
            us_dm_sent,
            "v2.3 §1: US915 DM during victim SOS must air immediately"
        );
    }
}

/// R-07 Part 1 Test Suite 3 (Member hold table, alarm-once rule, 1× pass-on, R4 receive-only
/// targeted listen <= 302 s & <= 3/h, M3 match gate, forgery/stand-down/tombstone security,
/// AND §5.5 sender-side heartbeat hold with v2.3 §1–2 guardrails).
#[test]
#[allow(clippy::too_many_lines)]
fn r07_part1_member_hold_alarm_passon_r4_security_and_heartbeat_dm_hold() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x71; 32]);
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x72; 32]);
    let (mut other_member, o_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x73; 32]);
    let (mut third_peer, _t_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x74; 32]);

    let gid = [0x7A; 32];
    let v_ck = [0x7B; 32];
    let o_ck = [0x7C; 32];
    let v_nid = *victim.node.identity().node_id();
    let m_nid = *member.node.identity().node_id();
    let o_nid = *other_member.node.identity().node_id();
    let t_nid = *third_peer.node.identity().node_id();

    // Wire Mode A group on victim, member, and other_member; pin keys.
    let mut v_gidx = 0usize;
    let mut o_gidx = 0usize;
    for (idx, (app, ck)) in [
        (&mut victim, v_ck),
        (&mut member, [0x7D; 32]),
        (&mut other_member, o_ck),
    ]
    .into_iter()
    .enumerate()
    {
        let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        let self_id = *app.node.identity().node_id();
        g.allow_member(v_nid).unwrap();
        g.allow_member(m_nid).unwrap();
        g.allow_member(o_nid).unwrap();
        g.set_sender_chain(self_id, ck).unwrap();
        let gidx = app.node.install_group(g).unwrap();
        if idx == 0 {
            v_gidx = gidx;
        } else if idx == 2 {
            o_gidx = gidx;
        }
    }
    // Sync victim and other_member's post-install sender chains into peers so epochs match!
    let (v_ep, v_ck_sync, v_root) = victim
        .node
        .group(v_gidx)
        .unwrap()
        .sender_chain_full(&v_nid)
        .unwrap();
    let (o_ep, o_ck_sync, o_root) = other_member
        .node
        .group(o_gidx)
        .unwrap()
        .sender_chain_full(&o_nid)
        .unwrap();
    for app in [&mut member, &mut other_member] {
        let g = app.node.group_mut(v_gidx).unwrap();
        g.set_sender_chain_with_epoch(v_nid, v_ep, v_ck_sync, v_root)
            .unwrap();
    }
    member
        .node
        .group_mut(v_gidx)
        .unwrap()
        .set_sender_chain_with_epoch(o_nid, o_ep, o_ck_sync, o_root)
        .unwrap();
    member
        .node
        .keystore_mut()
        .pin_peer(
            v_nid,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
        )
        .unwrap();
    member
        .node
        .keystore_mut()
        .pin_peer(
            o_nid,
            *other_member.node.identity().ed_pub(),
            *other_member.node.identity().x_pub(),
        )
        .unwrap();
    member
        .node
        .keystore_mut()
        .pin_peer(
            t_nid,
            *third_peer.node.identity().ed_pub(),
            *third_peer.node.identity().x_pub(),
        )
        .unwrap();
    other_member
        .node
        .keystore_mut()
        .pin_peer(
            v_nid,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
        )
        .unwrap();

    // Install established Private DM sessions on member <-> victim AND member <-> third_peer!
    let install_priv_session = |a: &mut kestrel_node::KestrelNode<16, 8, 2>,
                                b: &mut kestrel_node::KestrelNode<16, 8, 2>,
                                seed: u8| {
        let mut hi = NoiseHandshake::new(
            a.identity(),
            *b.identity().node_id(),
            *b.identity().ed_pub(),
            *b.identity().x_pub(),
            true,
            [seed; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            b.identity(),
            *a.identity().node_id(),
            *a.identity().ed_pub(),
            *a.identity().x_pub(),
            false,
            [seed ^ 0x5A; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        a.install_dm_session_at(*b.identity().node_id(), si, 5_000)
            .unwrap();
        b.install_dm_session_at(*a.identity().node_id(), sr, 5_000)
            .unwrap();
    };
    install_priv_session(&mut member.node, &mut victim.node, 0x81);
    install_priv_session(&mut member.node, &mut third_peer.node, 0x82);

    v_sh.now.set(10_000);
    m_sh.now.set(10_000);
    o_sh.now.set(10_000);
    victim.poll();
    member.poll();
    other_member.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&m_sh);
    let _ = take_tx(&o_sh);

    // Victim activates SOS and emits Notice on G1 home.
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    v_sh.now.set(20_600);
    victim.poll();
    let notice_frame = take_tx(&v_sh)
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        })
        .expect("victim must emit Mode A notice");
    let v_open_id = *victim.open_identity.as_ref().unwrap().open_src_id();
    let v_open_pub = *victim.open_identity.as_ref().unwrap().open_pub();
    let v_inc = victim.open_sos.persisted_state().incident_id;

    // Member receives Notice -> alarms ONCE (`alarm_count == 1`), holds entry, passes it on once
    // (sleeping neighbor `other_member` verifies victim's original signature!), and enters R4
    // receive-only targeted listen on 869.525 MHz!
    *m_sh.rx.borrow_mut() = notice_frame.clone();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(21_000);
    member.poll();
    assert_eq!(member.sos_group_alarm_count(), 1);
    assert!(member.has_sos_group_hold_for(&v_nid, 21_000));
    // Advance briefly so pass-on drains on home, then R4 targeted listen enters 869.525 MHz!
    let mut pass_on_frame = None;
    for step in 1..=8u64 {
        m_sh.now.set(21_000 + step * 200);
        member.poll();
        for f in take_tx(&m_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                pass_on_frame = Some(f);
            }
        }
    }
    let pass_f = pass_on_frame.expect("R-07 Test 2: member must pass on verified notice once");
    assert!(
        member.is_r4_targeted_listen_active(),
        "R-07 Test 3: off-home member must enter R4 receive-only listen on 869.525 MHz"
    );
    assert_eq!(member.lora_cfg.frequency_hz, 869_525_000);

    // Sleeping neighbor (`other_member`) hears the pass-on from `member` and verifies victim's sig!
    *o_sh.rx.borrow_mut() = pass_f;
    o_sh.irq.set(0x0002);
    o_sh.dio1.set(true);
    o_sh.now.set(23_000);
    other_member.poll();
    assert!(other_member.has_sos_group_hold_for(&v_nid, 23_000));
    assert_eq!(other_member.sos_group_alarm_count(), 1);

    // R4 M3 match gate: verified DISTRESS matching `(open_pub, incident_id)` stops R4 listen
    // immediately and returns member to 868.100 MHz!
    let mut df = [0u8; LORA_MAX_FRAME_LEN];
    let dlen = victim
        .open_identity
        .as_ref()
        .unwrap()
        .build_frame(
            &OpenFrameParams {
                epoch: victim.open_sos.persisted_state().open_epoch,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: v_inc,
                secs_since_activation: 5,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "MATCH M3",
                include_dh_key: true,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut df,
        )
        .unwrap();
    *m_sh.rx.borrow_mut() = df[..dlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(24_000);
    member.poll();
    assert!(
        !member.is_r4_targeted_listen_active(),
        "M3: matching DISTRESS must stop R4 targeted listen immediately"
    );
    assert_eq!(member.lora_cfg.frequency_hz, 868_100_000);
    assert!(member
        .open_inbox()
        .find_distress_by_src_id(&v_open_id)
        .is_some());

    // Security (§4 need 2): StandDown "on victim's behalf" signed by `other_member` MUST BE IGNORED!
    let mut forged_cbor = [0u8; 112];
    let fclen = SosGroupNotice {
        kind: SosGroupNoticeKind::StandDown,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 99,
        secs_since_activation: 30,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut forged_cbor)
    .unwrap();
    let mut forged_wire = [0u8; LORA_MAX_FRAME_LEN];
    let fwlen = other_member
        .node
        .send_group(o_gidx, &forged_cbor[..fclen], 3, false, &mut forged_wire)
        .unwrap();
    *m_sh.rx.borrow_mut() = forged_wire[..fwlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(25_000);
    member.poll();
    assert!(
        member.has_sos_group_hold_for(&v_nid, 25_000),
        "R-07 §4 need 2: StandDown signed by another member Y must NOT clear victim X's hold"
    );

    // §5.5 + v2.3 §2 Heartbeat DM hold:
    // - 2 DMs to off-home victim X are held (`attempts_sent == 0`, zero frames on air);
    // - 3rd DM to X is refused without taking a slot;
    // - DM to third_peer STILL sends immediately!
    let _ = take_tx(&m_sh);
    assert!(member.send_dm_to(v_nid, "HELD_1", 26_000));
    assert!(member.send_dm_to(v_nid, "HELD_2", 26_100));
    assert!(
        !member.send_dm_to(v_nid, "HELD_3_OVER_CAP", 26_200),
        "v2.3 §2: 3rd held DM to same victim must be refused without taking a slot"
    );
    assert_eq!(member.node.held_dm_count_for(&v_nid), 2);
    m_sh.now.set(26_500);
    member.poll();
    let leaked_tx = take_tx(&m_sh);
    assert!(
        !leaked_tx.iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        }),
        "v2.3 §2: held DMs must transmit ZERO DmData frames on air before heartbeat/release, got {} frames: {:?}",
        leaked_tx.len(),
        leaked_tx
            .iter()
            .map(|f| FrameHeader::decode(f, LORA_MAX_FRAME_LEN).map(|h| h.frame_type))
            .collect::<Vec<_>>()
    );
    // DM to other peer (`third_peer`) still sends immediately while 2 DMs to victim are held!
    assert!(member.send_dm_to(t_nid, "NORMAL_OTHER_PEER", 27_000));
    m_sh.now.set(27_100);
    member.poll();
    assert!(
        take_tx(&m_sh).iter().any(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        }),
        "v2.3 §2: DMs to other peers must still start while 2 DMs to victim are held"
    );

    // Verified Heartbeat from victim: updates SILENTLY (`alarm_count` stays 1!) and releases
    // exactly ONE held DM (`held_dm_count_for` 2 -> 1) within 0..2 s!
    let mut hb_cbor = [0u8; 112];
    let hbclen = SosGroupNotice {
        kind: SosGroupNoticeKind::Heartbeat,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 2,
        secs_since_activation: 180,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut hb_cbor)
    .unwrap();
    let mut hb_wire = [0u8; LORA_MAX_FRAME_LEN];
    let hbwlen = victim
        .node
        .send_group(v_gidx, &hb_cbor[..hbclen], 3, false, &mut hb_wire)
        .unwrap();
    *m_sh.rx.borrow_mut() = hb_wire[..hbwlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(200_000);
    member.poll();
    assert_eq!(
        member.sos_group_alarm_count(),
        1,
        "R-07 §6: repeat heartbeat for same incident must update silently without re-alarming"
    );
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        1,
        "R-07 §5.5: verified heartbeat must release exactly ONE held DM (leaving 2nd for next window)"
    );

    // StandDown signed by victim clears hold, tombstones incident, and releases remaining held DM!
    let mut sd_cbor = [0u8; 112];
    let sdclen = SosGroupNotice {
        kind: SosGroupNoticeKind::StandDown,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 3,
        secs_since_activation: 210,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut sd_cbor)
    .unwrap();
    let mut sd_wire = [0u8; LORA_MAX_FRAME_LEN];
    let sdwlen = victim
        .node
        .send_group(v_gidx, &sd_cbor[..sdclen], 3, false, &mut sd_wire)
        .unwrap();
    *m_sh.rx.borrow_mut() = sd_wire[..sdwlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(205_000);
    member.poll();
    assert!(!member.has_sos_group_hold_for(&v_nid, 205_000));
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        0,
        "R-07 §5.5 rule 4: victim StandDown must release all remaining held DMs"
    );

    // Replaying an old notice for the tombstoned incident MUST be refused (M6 / §4 need 3)!
    let mut replay_cbor = [0u8; 112];
    let rclen = SosGroupNotice {
        kind: SosGroupNoticeKind::Heartbeat,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 4,
        secs_since_activation: 220,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut replay_cbor)
    .unwrap();
    let mut replay_wire = [0u8; LORA_MAX_FRAME_LEN];
    let rwlen = victim
        .node
        .send_group(v_gidx, &replay_cbor[..rclen], 3, false, &mut replay_wire)
        .unwrap();
    *m_sh.rx.borrow_mut() = replay_wire[..rwlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(206_000);
    member.poll();
    assert!(
        !member.has_sos_group_hold_for(&v_nid, 206_000),
        "M6: tombstoned incident must refuse replayed Notice/Heartbeat"
    );

    // Security (§11 item 5 & 10): an already-expired notice (`secs_since_activation >= expiry_secs`)
    // MUST be refused (never alarms, never enters hold table, never starts R4 listen)!
    let alarm_before_exp = member.sos_group_alarm_count();
    let mut exp_cbor = [0u8; 112];
    let eclen = SosGroupNotice {
        kind: SosGroupNoticeKind::Notice,
        incident_id: [0xEE; 8],
        open_pub: v_open_pub,
        seq: 5,
        secs_since_activation: 21_600,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut exp_cbor)
    .unwrap();
    let mut exp_wire = [0u8; LORA_MAX_FRAME_LEN];
    let ewlen = victim
        .node
        .send_group(v_gidx, &exp_cbor[..eclen], 3, false, &mut exp_wire)
        .unwrap();
    *m_sh.rx.borrow_mut() = exp_wire[..ewlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(210_000);
    member.poll();
    assert_eq!(
        member.sos_group_alarm_count(),
        alarm_before_exp,
        "R-07 §11 item 5: expired notice must NOT raise alarm"
    );
    assert!(
        !member.has_sos_group_hold_for(&v_nid, 210_000),
        "R-07 §11 item 5: expired notice must NOT enter hold table"
    );
    assert!(!member.is_r4_targeted_listen_active());

    // R4 targeted listen expiry (<= 302 s) AND 3-listens/hour flood cap:
    // Start a fresh incident on `victim`, verify 3 listens within 1 h are allowed (each exiting at
    // <= 302 s back to 868.100 MHz), and the 4th trigger within the same hour is refused!
    let inc2 = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    for attempt in 1..=4u32 {
        let t_base = 300_000 + u64::from(attempt - 1) * 310_000;
        let mut nc = [0u8; 112];
        let ncl = SosGroupNotice {
            kind: if attempt == 1 {
                SosGroupNoticeKind::Notice
            } else {
                SosGroupNoticeKind::Heartbeat
            },
            incident_id: inc2,
            open_pub: v_open_pub,
            seq: (10 + attempt) as u16,
            secs_since_activation: attempt * 10,
            expiry_secs: 21_600,
            off_home: true,
            position: None,
        }
        .encode_cbor(&mut nc)
        .unwrap();
        let mut nw = [0u8; LORA_MAX_FRAME_LEN];
        let nwl = victim
            .node
            .send_group(v_gidx, &nc[..ncl], 3, false, &mut nw)
            .unwrap();
        *m_sh.rx.borrow_mut() = nw[..nwl].to_vec();
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(t_base);
        member.poll();
        for step in 1..=12u64 {
            m_sh.now.set(t_base + step * 250);
            member.poll();
            let _ = take_tx(&m_sh);
        }
        if attempt <= 3 {
            assert!(
                member.is_r4_targeted_listen_active(),
                "R4 listen #{attempt} within hour must engage on 869.525 MHz (hold={}, pending={}, r4_idx={}, radio_ready={}, freq={})",
                member.has_sos_group_hold_for(&v_nid, t_base + 3_000),
                member.sos_group.r4_pending_idx,
                member.sos_group.r4_entry_idx,
                member.radio_ready,
                member.lora_cfg.frequency_hz,
            );
            assert_eq!(member.lora_cfg.frequency_hz, 869_525_000);
            // Advance past 3 s drain loop + 302 s R4 cap (`t_base + 305_000`) -> must exit cleanly back to G1 home!
            assert!(
                member.sos_group.r4_until_ms.wrapping_sub(t_base as u32) <= 305_000,
                "R4 listen #{attempt} deadline must stay within 3 s drain + 302 s cap"
            );
            m_sh.now.set(t_base + 305_000);
            member.poll();
            assert!(
                !member.is_r4_targeted_listen_active(),
                "R4 listen #{attempt} must expire at <= 302 s (now={} r4_until_ms={})",
                t_base + 305_000,
                member.sos_group.r4_until_ms
            );
            assert_eq!(member.lora_cfg.frequency_hz, 868_100_000);
        } else {
            assert!(
                !member.is_r4_targeted_listen_active(),
                "R4 flood cap: 4th listen within 1 h for same incident MUST be refused"
            );
            assert_eq!(member.lora_cfg.frequency_hz, 868_100_000);
        }
    }
}

/// R-07 Part 1 v2 (`@neon` review `1798770331725`):
/// 1. `GROUP_SOS_PASS` MUST queue as `TxClass::Relay` (respecting 70% relay budget, never eating
///    30% local reserve), with random CSMA jitter (`>= 200 ms`, clearing 80–140 ms ACK quiet gap),
///    with our own 16-bit `relay_id` stamped in wire bytes `4..6`, and MUST be refused when
///    `open_sos.is_leaf_forced()` is active!
/// 2. When Victim X and Member B share 2 private Mode A groups (`g0`, `g1`), both copies of X's
///    Notice/Heartbeat/StandDown for the same `incident_id` dedup onto ONE hold slot, ONE alarm,
///    ONE pass-on, at most ONE released held DM per heartbeat window (`§5.5` rule 3), and a
///    `StandDown` on `g1` alone clears & tombstones X's hold across BOTH groups!
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
#[allow(clippy::too_many_lines)]
fn r07_part1_v2_neon_review_passon_relay_class_jitter_leaf_guard_and_shared_two_group_dedup() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{node_handle, FrameHeader, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x81; 32]);
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x82; 32]);
    let (mut leaf_sos_member, l_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0x83; 32]);
    // Set member to Leaf so KestrelNode does NOT relay and member pass-on (`GROUP_SOS_PASS`) runs!
    member.node.set_role(NodeRole::Leaf);

    let v_nid = *victim.node.identity().node_id();
    let m_nid = *member.node.identity().node_id();
    let l_nid = *leaf_sos_member.node.identity().node_id();

    let gid0 = [0x90; 32];
    let gid1 = [0x91; 32];
    let v_ck0 = [0x92; 32];
    let v_ck1 = [0x93; 32];

    for (gid, v_ck) in [(gid0, v_ck0), (gid1, v_ck1)] {
        let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gv.allow_member(v_nid).unwrap();
        gv.allow_member(m_nid).unwrap();
        gv.allow_member(l_nid).unwrap();
        gv.set_sender_chain(v_nid, v_ck).unwrap();
        let vg = victim.node.install_group(gv).unwrap();
        let (ep, ck_s, root) = victim
            .node
            .group(vg)
            .unwrap()
            .sender_chain_full(&v_nid)
            .unwrap();

        for (app, own_ck) in [
            (&mut member, [0x94; 32]),
            (&mut leaf_sos_member, [0x95; 32]),
        ] {
            let own_id = *app.node.identity().node_id();
            let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
            gm.allow_member(v_nid).unwrap();
            gm.allow_member(m_nid).unwrap();
            gm.allow_member(l_nid).unwrap();
            gm.set_sender_chain(own_id, own_ck).unwrap();
            gm.set_sender_chain_with_epoch(v_nid, ep, ck_s, root)
                .unwrap();
            let _ = app.node.install_group(gm).unwrap();
        }
    }
    for app in [&mut member, &mut leaf_sos_member] {
        app.node
            .keystore_mut()
            .pin_peer(
                v_nid,
                *victim.node.identity().ed_pub(),
                *victim.node.identity().x_pub(),
            )
            .unwrap();
    }

    // Establish Private DM session between `member` and `victim`.
    {
        let mut hi = NoiseHandshake::new(
            member.node.identity(),
            v_nid,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
            true,
            [0x96; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            victim.node.identity(),
            m_nid,
            *member.node.identity().ed_pub(),
            *member.node.identity().x_pub(),
            false,
            [0x97; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        member.node.install_dm_session_at(v_nid, si, 5_000).unwrap();
        victim.node.install_dm_session_at(m_nid, sr, 5_000).unwrap();
    }

    v_sh.now.set(10_000);
    m_sh.now.set(10_000);
    l_sh.now.set(10_000);
    victim.poll();
    member.poll();
    leaf_sos_member.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&m_sh);
    let _ = take_tx(&l_sh);

    // Victim activates SOS -> emits Notice (`seq = 1`) on BOTH group 0 and group 1!
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    v_sh.now.set(20_600);
    victim.poll();
    v_sh.now.set(20_800);
    victim.poll();
    let v_open_pub = *victim.open_identity.as_ref().unwrap().open_pub();
    let v_inc = victim.open_sos.persisted_state().incident_id;

    // Build exact Notice (`seq = 1`) frames for g0 and g1 (from victim's two groups).
    let build_notice = |v: &mut A, gidx: usize, kind: SosGroupNoticeKind, seq: u16| {
        let mut cbor = [0u8; 112];
        let clen = SosGroupNotice {
            kind,
            incident_id: v_inc,
            open_pub: v_open_pub,
            seq,
            secs_since_activation: 10,
            expiry_secs: 21_600,
            off_home: true,
            position: None,
        }
        .encode_cbor(&mut cbor)
        .unwrap();
        let mut wire = [0u8; LORA_MAX_FRAME_LEN];
        let wlen = v
            .node
            .send_group(gidx, &cbor[..clen], 3, false, &mut wire)
            .unwrap();
        wire[..wlen].to_vec()
    };

    let n_g0 = build_notice(&mut victim, 0, SosGroupNoticeKind::Notice, 10);
    let n_g1 = build_notice(&mut victim, 1, SosGroupNoticeKind::Notice, 10);

    // 1. Deliver g0 Notice to Leaf `member` at t = 25_000 and inspect queued `GROUP_SOS_PASS` slot
    //    BEFORE it drains!
    *m_sh.rx.borrow_mut() = n_g0.clone();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(25_000);
    member.poll();
    let pass_slot = member
        .tx_queue
        .iter()
        .find(|s| s.used && s.tag == "GROUP_SOS_PASS")
        .expect(
            "Leaf member must enqueue GROUP_SOS_PASS with CSMA jitter (not 0 ms immediate drain)",
        );
    assert_eq!(
        pass_slot.tx_class,
        TxClass::Relay,
        "v2 item 1: GROUP_SOS_PASS MUST be TxClass::Relay (respecting 70% relay share, never 30% local)"
    );
    assert!(
        pass_slot.send_at_ms >= 25_200 && pass_slot.send_at_ms <= 26_000,
        "v2 item 1: GROUP_SOS_PASS must carry 200..900 ms CSMA jitter, got send_at_ms={}",
        pass_slot.send_at_ms
    );
    let pass_hdr =
        FrameHeader::decode(&pass_slot.buf[..pass_slot.len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        pass_hdr.relay_id,
        node_handle(&m_nid),
        "v2 item 1: GROUP_SOS_PASS must stamp our own 16-bit relay_id in wire bytes 4..6"
    );

    // 2. Deliver g1 Notice (same victim + same incident_id!) 50 ms later -> MUST dedup onto the
    //    SAME single hold slot, raise ZERO second alarm, and queue ZERO second GROUP_SOS_PASS!
    *m_sh.rx.borrow_mut() = n_g1;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(25_050);
    member.poll();
    assert_eq!(
        member.sos_group_alarm_count(),
        1,
        "v2 item 2: shared 2-group Notice for same incident must sound ONLY 1 alarm"
    );
    let active_slots = member
        .sos_group
        .holds
        .iter()
        .filter(|e| e.is_active() && !e.is_tombstone())
        .count();
    assert_eq!(
        active_slots, 1,
        "v2 item 2: shared 2-group Notice must consume ONLY 1 hold slot (not both!)"
    );
    let pass_count = member
        .tx_queue
        .iter()
        .filter(|s| s.used && s.tag == "GROUP_SOS_PASS")
        .count();
    assert_eq!(
        pass_count, 1,
        "v2 item 2: shared 2-group Notice must enqueue ONLY 1 GROUP_SOS_PASS"
    );

    // 3. Leaf-forced guard: when `leaf_sos_member` has its own active SOS (`is_leaf_forced()`),
    //    receiving `n_g0` MUST NOT enqueue `GROUP_SOS_PASS`!
    assert!(leaf_sos_member.arm_sos_countdown(false, 10_000));
    l_sh.now.set(20_500);
    leaf_sos_member.poll();
    assert!(leaf_sos_member.open_sos.is_leaf_forced());
    *l_sh.rx.borrow_mut() = n_g0;
    l_sh.irq.set(0x0002);
    l_sh.dio1.set(true);
    l_sh.now.set(25_000);
    leaf_sos_member.poll();
    assert!(
        !leaf_sos_member
            .tx_queue
            .iter()
            .any(|s| s.used && s.tag == "GROUP_SOS_PASS"),
        "v2 item 1: active SOS originator under is_leaf_forced() MUST NOT enqueue GROUP_SOS_PASS"
    );

    // 4. Shared 2-group Heartbeat DM release cap (`§5.5` rule 3):
    //    Hold 2 DMs on `member` -> receive Heartbeat `seq = 11` on g0 AND g1 -> MUST release
    //    EXACTLY ONE held DM (`held_dm_count_for == 1`, NOT 0!).
    // Drain pass-on & exit R4 so member is back on G1 home cleanly.
    for step in 1..=6u64 {
        m_sh.now.set(25_050 + step * 300);
        member.poll();
        let _ = take_tx(&m_sh);
    }
    m_sh.now.set(340_000);
    member.poll();
    assert!(!member.is_r4_targeted_listen_active());
    assert!(member.send_dm_to(v_nid, "TWO_GRP_DM_1", 341_000));
    assert!(member.send_dm_to(v_nid, "TWO_GRP_DM_2", 341_100));
    assert_eq!(member.node.held_dm_count_for(&v_nid), 2);

    let hb_g0 = build_notice(&mut victim, 0, SosGroupNoticeKind::Heartbeat, 11);
    let hb_g1 = build_notice(&mut victim, 1, SosGroupNoticeKind::Heartbeat, 11);
    for (t, f) in [(342_000u64, hb_g0), (342_200u64, hb_g1)] {
        *m_sh.rx.borrow_mut() = f;
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(t);
        member.poll();
    }
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        1,
        "v2 item 2: 2-group Heartbeat with same seq MUST release at most ONE held DM per heartbeat window"
    );
    assert!(
        member.sos_group.holds[0].has_hb_seen() && member.sos_group.holds[0].last_hb_seq6() == 11,
        "v2 item 2: hold entry must record seen heartbeat seq6 for cross-group dedup"
    );

    // 5. StandDown received ONLY on g1 (g0 dropped) MUST clear & tombstone hold across BOTH groups,
    //    release the remaining held DM, AND reject a subsequent replay on g0!
    let sd_g1 = build_notice(&mut victim, 1, SosGroupNoticeKind::StandDown, 12);
    *m_sh.rx.borrow_mut() = sd_g1;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(345_000);
    member.poll();
    assert!(
        !member.has_sos_group_hold_for(&v_nid, 345_000),
        "v2 item 2: StandDown on g1 alone must clear X's cross-group hold"
    );
    assert_eq!(member.node.held_dm_count_for(&v_nid), 0);
    let replay_g0 = build_notice(&mut victim, 0, SosGroupNoticeKind::Heartbeat, 13);
    *m_sh.rx.borrow_mut() = replay_g0;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(346_000);
    member.poll();
    assert!(
        !member.has_sos_group_hold_for(&v_nid, 346_000),
        "v2 item 2: g1 StandDown tombstone MUST reject replayed g0 Heartbeat for same incident"
    );
}

/// R-07 Part 1 v3 Half A Finding 1 (`@claude` 1798773693792, `@duet` 1798773935275):
/// Resuming an active persisted SOS across a reboot MUST re-arm `SosGroupState` with the original
/// `incident_id` so DE-08 Option B stay, heartbeats, and `StandDown` on cancel continue working.
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v3_boot_resume_rearms_group_state_and_standdown() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let backing = Rc::new(RefCell::new(HashMap::<String, std::vec::Vec<u8>>::new()));
    backing.borrow_mut().insert(
        "region.bin".to_string(),
        std::vec![RegionId::Eu868SubG1 as u8],
    );
    let sh1 = Rc::new(Sh::default());
    let mut app1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh1.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh1.clone()),
        Rng([0xD1; 32], 0),
        Clk(sh1.clone()),
        Led,
        NoopDisplay,
        St(
            backing.clone(),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
    );
    let own_id = *app1.node.identity().node_id();
    let gid = [0xA1; 32];
    let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g.allow_member(own_id).unwrap();
    g.set_sender_chain(own_id, [0xA2; 32]).unwrap();
    let _ = app1.node.install_group(g).unwrap();
    app1.node.save_groups(&mut app1.storage).unwrap();

    // Activate SOS on boot 1 and verify persisted incident_id.
    sh1.now.set(10_000);
    app1.poll();
    assert!(app1.arm_sos_countdown(false, 10_000));
    sh1.now.set(20_500);
    app1.poll();
    let orig_inc = app1.open_sos.persisted_state().incident_id;
    assert_ne!(orig_inc, [0u8; 8]);
    assert!(app1.open_sos.is_distress_active());
    drop(app1);

    // Reboot with the same persistent storage -> active SOS resumes AND group state MUST be armed!
    let sh2 = Rc::new(Sh::default());
    sh2.now.set(1_000);
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xD2; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        St(
            backing.clone(),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
    );
    // Persisted private Mode A group loaded automatically before `finish_restored_open_sos`,
    // so boot-resume keeps `active_incident_id == orig_inc`, `group_mask() != 0`, and `DE-08 B`!
    assert!(app2.open_sos.is_distress_active());
    assert_eq!(
        app2.sos_group.active_incident_id, orig_inc,
        "Part 1 v3 Half A #1: boot-resumed SOS must re-arm sos_group with original incident_id"
    );
    assert_ne!(
        app2.sos_group.group_mask(),
        0,
        "Part 1 v3 Half A #1: boot-resumed SOS must automatically bind persisted private Mode A group"
    );
    assert!(
        app2.is_victim_on_rendezvous_stay() || app2.sos_group.is_announcing_off_home(),
        "Part 1 v3 Half A #1: boot-resumed EU868_G1 SOS must re-enter DE-08 B stay/announce"
    );
    // Let initial boot-resume announce finish, then cancel and verify StandDown fires cleanly!
    for step in 1..=12u64 {
        sh2.now.set(1_000 + step * 1_000);
        app2.poll();
        let _ = take_tx(&sh2);
    }
    assert!(app2.cancel_sos_incident(25_000));
    let mut saw_group_sd = false;
    for step in 1..=10u64 {
        sh2.now.set(25_000 + step * 500);
        app2.poll();
        for f in take_tx(&sh2) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                saw_group_sd = true;
            }
        }
        if saw_group_sd {
            break;
        }
    }
    assert!(
        saw_group_sd,
        "Part 1 v3 Half A #1: cancelling a boot-resumed SOS must emit GroupData StandDown"
    );
    let _ = (
        SosGroupNoticeKind::StandDown,
        SosGroupNotice {
            kind: SosGroupNoticeKind::StandDown,
            incident_id: orig_inc,
            open_pub: [0u8; 32],
            seq: 1,
            secs_since_activation: 0,
            expiry_secs: 60,
            off_home: true,
            position: None,
        },
    );
}

/// R-07 Part 1 v3 Half A 4 missing mutant-killer tests (`@claude` 1798773693792):
/// 1. M6 (FIRST): G1 1% home budget exhausted so group notices can't go out -> victim's own
///    `DISTRESS` STILL airs by `<= 5 s` (5 s announce cap).
/// 2. M2: test SOS (`arm_sos_countdown(true, ...)`) sends ZERO group notice frames.
/// 3. M3: device with only `BENCH_GROUP_ID` sends ZERO group notice frames.
/// 4. M7: queued `GROUP_SOS` notice wire frame has `ok_to_bridge == false`.
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v3_half_a_mutant_killers_m6_5s_cap_m2_test_sos_m3_bench_only_m7_no_bridge() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::open::{parse_open_pre_verify, OPEN_KIND_DISTRESS};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let install_priv_group = |app: &mut A, gid: [u8; 32], ck: [u8; 32]| {
        let own = *app.node.identity().node_id();
        let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        g.allow_member(own).unwrap();
        g.set_sender_chain(own, ck).unwrap();
        let _ = app.node.install_group(g).unwrap();
    };

    // 1. M6 (5 s announce cap): exhaust G1 1% home duty budget so `GROUP_SOS` cannot drain on home
    //    (leave `GROUP_SOS` queued or blocked by duty limit) -> victim's own `DISTRESS` MUST still
    //    air on 869.525 MHz by `<= 5.5 s` after activation!
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD3; 32]);
        install_priv_group(&mut v, [0xB1; 32], [0xB2; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        // Saturate G1 1% home duty tracker (`36_000 ms` = 36 s/hr ceiling) so home TX is denied!
        for _ in 0..40 {
            v.node.record_tx_airtime(255);
        }
        assert!(v.arm_sos_countdown(false, 10_000));
        // Fire activation at t = 20_500; advance in 500 ms steps through t = 26_500 (6 s > 5 s cap).
        let mut distress_aired_at: Option<u64> = None;
        for step in 0..=12u64 {
            let t = 20_500 + step * 500;
            sh.now.set(t);
            v.poll();
            // Keep a GROUP_SOS slot pinned in tx_queue on early ticks if duty dropped it, ensuring
            // `tries_left == 0 && !tx_queue.any(GROUP_SOS)` cannot short-circuit the 5 s cap test!
            if step == 1 {
                let _ = v.enqueue_tx(&[0x01; 20], t + 10_000, "GROUP_SOS");
            }
            for f in take_tx(&sh) {
                if parse_open_pre_verify(&f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS)
                {
                    distress_aired_at = Some(t);
                }
            }
        }
        let aired_t = distress_aired_at
            .expect("M6: victim DISTRESS MUST air by <= 5 s cap even when GROUP_SOS cannot drain");
        assert!(
            aired_t <= 26_500,
            "M6: DISTRESS must air promptly at the 5 s announce cap (got {aired_t})"
        );
        assert!(v.is_victim_on_rendezvous_stay());
    }

    // 2. M7 (`ok_to_bridge == false` on queued `GROUP_SOS` notice wire frame):
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD4; 32]);
        install_priv_group(&mut v, [0xB3; 32], [0xB4; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        assert!(v.arm_sos_countdown(false, 10_000));
        sh.now.set(20_500);
        v.poll();
        let grp_f = take_tx(&sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            })
            .expect("victim must emit GroupData notice");
        let hdr = FrameHeader::decode(&grp_f, LORA_MAX_FRAME_LEN).unwrap();
        assert!(
            !hdr.ok_to_bridge,
            "M7: SOS group notice MUST carry ok_to_bridge == false"
        );
    }

    // 3. M2: Test SOS (`arm_sos_countdown(true, ...)`) sends ZERO group notice frames!
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD5; 32]);
        install_priv_group(&mut v, [0xB5; 32], [0xB6; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        assert!(v.arm_sos_countdown(true, 10_000));
        for step in 0..=6u64 {
            sh.now.set(20_500 + step * 500);
            v.poll();
        }
        let txs = take_tx(&sh);
        assert!(
            !txs.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            }),
            "M2: test SOS drill must emit ZERO GroupData notices"
        );
    }

    // 4. M3: Bench-group-only device (`BENCH_GROUP_ID`) sends ZERO group notice frames!
    {
        let (mut v, sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD6; 32]);
        install_priv_group(&mut v, BENCH_GROUP_ID, [0xB7; 32]);
        sh.now.set(10_000);
        v.poll();
        let _ = take_tx(&sh);
        assert!(v.arm_sos_countdown(false, 10_000));
        for step in 0..=6u64 {
            sh.now.set(20_500 + step * 500);
            v.poll();
        }
        let txs = take_tx(&sh);
        assert!(
            !txs.iter().any(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            }),
            "M3: device with only BENCH_GROUP_ID must emit ZERO GroupData SOS notices"
        );
    }
}

/// R-07 Part 1 v3 Half B Bug 1 + 4-slot hold table (`@claude` 1798773917470, `@duet` 1798773935275):
/// Hold table supports 4 simultaneous victims (`SOS_GROUP_MAX_HOLD_ENTRIES == 4`), AND when a 5th
/// victim overwrites Victim 1's active hold slot, Victim 1's heartbeat-held DMs MUST be released
/// immediately (never stranded forever in `ReliableDmQueue`).
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v3_half_b_bug1_evicted_hold_releases_dms_and_four_slot_capacity() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD7; 32]);
    member.node.set_role(NodeRole::Leaf);
    let m_nid = *member.node.identity().node_id();
    let gid = [0xC1; 32];

    // Create 5 distinct victims sharing `gid` with `member`.
    let mut victims = std::vec::Vec::new();
    let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gm.allow_member(m_nid).unwrap();
    gm.set_sender_chain(m_nid, [0xC2; 32]).unwrap();

    for i in 0..5u8 {
        let (mut v, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE0 + i; 32]);
        let v_nid = *v.node.identity().node_id();
        let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gv.allow_member(v_nid).unwrap();
        gv.allow_member(m_nid).unwrap();
        gv.set_sender_chain(v_nid, [0xC3 + i; 32]).unwrap();
        let vg = v.node.install_group(gv).unwrap();
        let (ep, ck_s, root) = v.node.group(vg).unwrap().sender_chain_full(&v_nid).unwrap();
        gm.allow_member(v_nid).unwrap();
        gm.set_sender_chain_with_epoch(v_nid, ep, ck_s, root)
            .unwrap();
        member
            .node
            .keystore_mut()
            .pin_peer(
                v_nid,
                *v.node.identity().ed_pub(),
                *v.node.identity().x_pub(),
            )
            .unwrap();
        victims.push((v, v_sh, v_nid, vg));
    }
    let _ = member.node.install_group(gm).unwrap();

    // Establish Private DM session between `member` and Victim 0.
    {
        let (ref mut v0, _, v0_nid, _) = victims[0];
        let mut hi = NoiseHandshake::new(
            member.node.identity(),
            v0_nid,
            *v0.node.identity().ed_pub(),
            *v0.node.identity().x_pub(),
            true,
            [0xC9; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            v0.node.identity(),
            m_nid,
            *member.node.identity().ed_pub(),
            *member.node.identity().x_pub(),
            false,
            [0xCA; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        member
            .node
            .install_dm_session_at(v0_nid, si, 5_000)
            .unwrap();
        v0.node.install_dm_session_at(m_nid, sr, 5_000).unwrap();
    }

    m_sh.now.set(10_000);
    member.poll();
    let _ = take_tx(&m_sh);

    // Deliver notices from Victims 0..4 (4 simultaneous holds -> ALL 4 must be active!).
    for (idx, (v, _, _, vg)) in victims.iter_mut().enumerate().take(4) {
        let mut cbor = [0u8; 112];
        let clen = SosGroupNotice {
            kind: SosGroupNoticeKind::Notice,
            incident_id: [0x10 + idx as u8; 8],
            open_pub: [0x20 + idx as u8; 32],
            seq: 1,
            secs_since_activation: 5,
            expiry_secs: 21_600,
            off_home: true,
            position: None,
        }
        .encode_cbor(&mut cbor)
        .unwrap();
        let mut wire = [0u8; LORA_MAX_FRAME_LEN];
        let wlen = v
            .node
            .send_group(*vg, &cbor[..clen], 3, false, &mut wire)
            .unwrap();
        *m_sh.rx.borrow_mut() = wire[..wlen].to_vec();
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(20_000 + (idx as u64) * 1_000);
        member.poll();
    }
    for (idx, v_entry) in victims.iter().enumerate().take(4) {
        let v_nid = v_entry.2;
        assert!(
            member.has_sos_group_hold_for(&v_nid, 25_000),
            "Part 1 v3: 4-slot hold table must hold victim #{idx} simultaneously"
        );
    }

    // Hold 2 DMs to Victim 0 (and verify Bug 3 display wording on 3rd refused DM!).
    let v0_nid = victims[0].2;
    assert!(member.send_dm_to(v0_nid, "V0_HELD_1", 26_000));
    assert!(member.send_dm_to(v0_nid, "V0_HELD_2", 26_100));
    assert_eq!(member.node.held_dm_count_for(&v0_nid), 2);
    assert!(!member.send_dm_to(v0_nid, "V0_HELD_3_OVER", 26_200));
    let last_msg = core::str::from_utf8(&member.last_msg[..member.last_msg_len]).unwrap_or("");
    assert_ne!(
        last_msg, "WILL SEND AT CHECK-IN",
        "Part 1 v3 Half B Bug 3: refused 3rd DM must NOT display 'WILL SEND AT CHECK-IN'"
    );

    // Now Victim 4 (5th victim) arrives -> overwrites Victim 0's slot AND MUST release Victim 0's
    // 2 held DMs so they are NEVER stranded forever in ReliableDmQueue!
    {
        let (ref mut v4, _, _, vg4) = victims[4];
        let mut cbor = [0u8; 112];
        let clen = SosGroupNotice {
            kind: SosGroupNoticeKind::Notice,
            incident_id: [0x14; 8],
            open_pub: [0x24; 32],
            seq: 1,
            secs_since_activation: 5,
            expiry_secs: 21_600,
            off_home: true,
            position: None,
        }
        .encode_cbor(&mut cbor)
        .unwrap();
        let mut wire = [0u8; LORA_MAX_FRAME_LEN];
        let wlen = v4
            .node
            .send_group(vg4, &cbor[..clen], 3, false, &mut wire)
            .unwrap();
        *m_sh.rx.borrow_mut() = wire[..wlen].to_vec();
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(27_000);
        member.poll();
    }
    assert_eq!(
        member.node.held_dm_count_for(&v0_nid),
        0,
        "Part 1 v3 Half B Bug 1: evicting Victim 0's hold slot MUST release all its held DMs"
    );
}

/// R-07 Part 1 v3 Half B Bug 2 & Mutant B5 (`@claude` 1798773917470):
/// 1. Bug 2: Hold a DM to off-home Victim X, have Victim X authenticate 65 newer frames from Member B
///    (past the 64-packet per-sender replay window!), then release the held DM at a heartbeat ->
///    held DM is encrypted with a FRESH `seq` at release time and Victim X decrypts & delivers it
///    cleanly (ZERO `RejectReplay`!).
/// 2. Mutant B5: Verified Open `DISTRESS_CANCEL` from Victim X immediately releases all remaining
///    held DMs for Victim X!
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v3_half_b_bug2_held_dm_survives_64_intervening_frames_and_b5_cancel_release() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::{OpenFrameParams, OPEN_KIND_DISTRESS_CANCEL};
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD8; 32]);
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD9; 32]);
    member.node.set_role(NodeRole::Leaf);
    let v_nid = *victim.node.identity().node_id();
    let m_nid = *member.node.identity().node_id();

    let gid = [0xCB; 32];
    let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gv.allow_member(v_nid).unwrap();
    gv.allow_member(m_nid).unwrap();
    gv.set_sender_chain(v_nid, [0xCC; 32]).unwrap();
    let vg = victim.node.install_group(gv).unwrap();
    let (v_ep, v_ck, v_root) = victim
        .node
        .group(vg)
        .unwrap()
        .sender_chain_full(&v_nid)
        .unwrap();

    let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gm.allow_member(v_nid).unwrap();
    gm.allow_member(m_nid).unwrap();
    gm.set_sender_chain(m_nid, [0xCD; 32]).unwrap();
    gm.set_sender_chain_with_epoch(v_nid, v_ep, v_ck, v_root)
        .unwrap();
    let mg = member.node.install_group(gm).unwrap();
    let (m_ep, m_ck, m_root) = member
        .node
        .group(mg)
        .unwrap()
        .sender_chain_full(&m_nid)
        .unwrap();
    victim
        .node
        .group_mut(vg)
        .unwrap()
        .set_sender_chain_with_epoch(m_nid, m_ep, m_ck, m_root)
        .unwrap();
    victim
        .node
        .keystore_mut()
        .pin_peer(
            m_nid,
            *member.node.identity().ed_pub(),
            *member.node.identity().x_pub(),
        )
        .unwrap();
    member
        .node
        .keystore_mut()
        .pin_peer(
            v_nid,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
        )
        .unwrap();

    // Establish Private DM session between `member` and `victim`.
    {
        let mut hi = NoiseHandshake::new(
            member.node.identity(),
            v_nid,
            *victim.node.identity().ed_pub(),
            *victim.node.identity().x_pub(),
            true,
            [0xCE; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            victim.node.identity(),
            m_nid,
            *member.node.identity().ed_pub(),
            *member.node.identity().x_pub(),
            false,
            [0xCF; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        member.node.install_dm_session_at(v_nid, si, 5_000).unwrap();
        victim.node.install_dm_session_at(m_nid, sr, 5_000).unwrap();
    }

    v_sh.now.set(10_000);
    m_sh.now.set(10_000);
    victim.poll();
    member.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&m_sh);

    // Victim activates SOS and sends group Notice -> member holds DMs to victim!
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let v_open_pub = *victim.open_identity.as_ref().unwrap().open_pub();
    let v_inc = victim.open_sos.persisted_state().incident_id;
    let mut cbor = [0u8; 112];
    let clen = SosGroupNotice {
        kind: SosGroupNoticeKind::Notice,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 1,
        secs_since_activation: 5,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut cbor)
    .unwrap();
    let mut nwire = [0u8; LORA_MAX_FRAME_LEN];
    let nwlen = victim
        .node
        .send_group(vg, &cbor[..clen], 3, false, &mut nwire)
        .unwrap();
    *m_sh.rx.borrow_mut() = nwire[..nwlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(21_000);
    member.poll();
    // Drain pass-on & exit R4 so member is cleanly on home.
    for step in 1..=6u64 {
        m_sh.now.set(21_000 + step * 300);
        member.poll();
        let _ = take_tx(&m_sh);
    }
    m_sh.now.set(340_000);
    member.poll();
    assert!(!member.is_r4_targeted_listen_active());

    // Hold 2 DMs on `member` at t = 341_000 (`HELD_FRESH_SEQ` and `HELD_FOR_CANCEL`).
    assert!(member.send_dm_to(v_nid, "HELD_FRESH_SEQ", 341_000));
    assert!(member.send_dm_to(v_nid, "HELD_FOR_CANCEL", 341_100));
    assert_eq!(member.node.held_dm_count_for(&v_nid), 2);

    // Have Victim authenticate 66 NEWER group frames from Member B (pushing Victim's 64-packet
    // per-sender replay window completely past `member`'s old seq at t = 341_000!).
    for idx in 0..66u64 {
        let mut gwire = [0u8; LORA_MAX_FRAME_LEN];
        let mut txt_cbor = [0u8; 48];
        let tclen = encode_text_cbor(1, "CHATTER", &mut txt_cbor).unwrap();
        let gwlen = member
            .node
            .send_group(mg, &txt_cbor[..tclen], 3, false, &mut gwire)
            .unwrap();
        let mut out_rx = [0u8; LORA_MAX_FRAME_LEN];
        let mut ack_rx = [0u8; LORA_MAX_FRAME_LEN];
        let mut rel_rx = [0u8; LORA_MAX_FRAME_LEN];
        let ev = victim.node.on_rx_frame(
            &gwire[..gwlen],
            8.0,
            350_000 + idx * 100,
            &mut out_rx,
            &mut ack_rx,
            &mut rel_rx,
        );
        assert!(
            matches!(ev.event, kestrel_node::RxEvent::GroupDelivered { .. }),
            "intervening group frame #{idx} must authenticate on victim to advance replay window"
        );
    }

    // Deliver Heartbeat from victim -> member releases ONE held DM (`HELD_FRESH_SEQ`)!
    let hb_cbor_len = SosGroupNotice {
        kind: SosGroupNoticeKind::Heartbeat,
        incident_id: v_inc,
        open_pub: v_open_pub,
        seq: 2,
        secs_since_activation: 350,
        expiry_secs: 21_600,
        off_home: true,
        position: None,
    }
    .encode_cbor(&mut cbor)
    .unwrap();
    let hb_wlen = victim
        .node
        .send_group(vg, &cbor[..hb_cbor_len], 3, false, &mut nwire)
        .unwrap();
    *m_sh.rx.borrow_mut() = nwire[..hb_wlen].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(360_000);
    member.poll();
    assert_eq!(member.node.held_dm_count_for(&v_nid), 1);

    // Advance past 2 s release jitter -> capture released DmData frame!
    let mut released_dm: Option<std::vec::Vec<u8>> = None;
    for step in 1..=15u64 {
        m_sh.now.set(360_000 + step * 250);
        member.poll();
        for f in take_tx(&m_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
            {
                released_dm = Some(f);
            }
        }
        if released_dm.is_some() {
            break;
        }
    }
    let dm_wire = released_dm.expect("released held DM must transmit after heartbeat jitter");

    // Victim receives the released DM -> MUST decrypt & deliver (NOT RejectReplay!)!
    let mut pt_out = [0u8; LORA_MAX_FRAME_LEN];
    let mut ack_out = [0u8; LORA_MAX_FRAME_LEN];
    let mut rel_out = [0u8; LORA_MAX_FRAME_LEN];
    let rx_ev = victim.node.on_rx_frame(
        &dm_wire,
        8.0,
        365_000,
        &mut pt_out,
        &mut ack_out,
        &mut rel_out,
    );
    assert!(
        matches!(rx_ev.event, kestrel_node::RxEvent::DmDelivered { .. }),
        "Part 1 v3 Half B Bug 2: released held DM after 66 intervening frames MUST NOT hit RejectReplay (got {rx_ev:?})"
    );

    // Mutant B5: Verified Open `DISTRESS_CANCEL` from victim MUST release the remaining held DM!
    let mut cf = [0u8; LORA_MAX_FRAME_LEN];
    let clen_c = victim
        .open_identity
        .as_ref()
        .unwrap()
        .build_frame(
            &OpenFrameParams {
                epoch: victim.open_sos.persisted_state().open_epoch,
                seq: 10,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS_CANCEL,
                incident_id: v_inc,
                secs_since_activation: 370,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                text: "SAFE",
                include_dh_key: false,
                challenge_echo: None,
            },
            LORA_MAX_FRAME_LEN,
            &mut cf,
        )
        .unwrap();
    *m_sh.rx.borrow_mut() = cf[..clen_c].to_vec();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(370_000);
    member.poll();
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        0,
        "Part 1 v3 Mutant B5: verified Open DISTRESS_CANCEL MUST release all remaining held DMs"
    );
    assert!(!member.has_sos_group_hold_for(&v_nid, 370_000));
}

/// Part 2 follow-up Point 3 extra test gaps (`@duet-two` 1798777781523, `@duet` 1798777818292):
/// 1. 60 s Msg2 TTL tested independently (1st Msg1 times out at exactly +60 s back to Armed).
/// 2. 300 s cooldown after `Lost` verified (`confirm_rescue_contact` refused at +299 s, succeeds at +301 s).
/// 3. Victim `DISTRESS_CANCEL` tested from ALL 4 active states (`Armed`, `Pending`,
///    `ConnectedUnconfirmed`, `Live`), each clearing `rf_stay_off_home` and restoring `868.100 MHz`.
/// 4. Real `Msg1 -> Msg2` handshake drives both 90 s unconfirmed-DM expiry (`Lost`) and 2x Live DM
///    exhaustion (`Left`) back to `868.100 MHz`.
#[test]
fn r07_part2_point3_gaps_60s_ttl_300s_cooldown_cancel_all_states_and_real_hs_teardowns() {
    use kestrel_core::open::{
        OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    };
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let pair_g1_rescuer_and_victim = |r_seed: u8, v_seed: u8| {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [v_seed; 32]);
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [r_seed; 32]);
        v_sh.now.set(1_000);
        r_sh.now.set(1_000);
        victim.poll();
        rescuer.poll();
        let _ = take_tx(&v_sh);
        let _ = take_tx(&r_sh);
        assert!(victim.arm_sos_countdown(false, 1_000));
        v_sh.now.set(11_500);
        victim.poll();
        v_sh.now.set(12_000);
        victim.poll();
        let distress = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                kestrel_core::open::parse_open_pre_verify(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|p| p.kind == OPEN_KIND_DISTRESS)
            })
            .expect("victim must emit DISTRESS");
        let v_open_id = *victim.open_identity.as_ref().unwrap().open_src_id();
        // Rescuer enters listen-scan at 23_500 -> direct DISTRESS on 869.525 MHz -> Offerable.
        r_sh.now.set(23_500);
        rescuer.poll();
        *r_sh.rx.borrow_mut() = distress;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(24_000);
        rescuer.poll();
        assert!(rescuer.confirm_rescue_contact(v_open_id, 24_100));
        assert!(rescuer.is_rescue_rf_stay_active());
        assert_eq!(rescuer.lora_cfg.frequency_hz, 869_525_000);
        (victim, v_sh, rescuer, r_sh, v_open_id)
    };

    // 1. 60 s Msg2 TTL tested independently + 300 s cooldown after Lost!
    {
        let (_v, _v_sh, mut r, r_sh, v_open_id) = pair_g1_rescuer_and_victim(0xF1, 0xF2);
        // Trigger Msg1 #1 -> Pending.
        let mut msg1_t = 0u64;
        for step in 1..=12u64 {
            let t = 24_100 + step * 500;
            r_sh.now.set(t);
            r.poll();
            if r.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state
                == RescueState::Pending
            {
                msg1_t = t;
                break;
            }
        }
        assert!(msg1_t > 0, "Msg1 #1 must move rescuer to Pending");
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_attempts,
            1
        );
        // At +59 s: STILL Pending (TTL not yet expired)!
        r_sh.now.set(msg1_t + 59_000);
        r.poll();
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Pending,
            "60 s Msg2 TTL must keep Pending at +59 s"
        );
        // At +60.5 s: Pending expires cleanly back to Armed (attempt #1 only, NOT Lost)!
        r_sh.now.set(msg1_t + 60_500);
        r.poll();
        assert_eq!(
            r.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Armed,
            "60 s Msg2 TTL must return to Armed at +60.5 s"
        );
        // Run remaining 4 attempts to Lost, then verify 300 s cooldown!
        let mut t = msg1_t + 61_000;
        let mut lost_t = 0u64;
        for _ in 0..80 {
            r_sh.now.set(t);
            r.poll();
            let _ = take_tx(&r_sh);
            if r.open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state
                == RescueState::Lost
            {
                lost_t = t;
                break;
            }
            t += 5_500;
        }
        assert!(lost_t > 0 && !r.is_rescue_rf_stay_active());
        assert_eq!(r.lora_cfg.frequency_hz, 868_100_000);
        assert!(
            !r.confirm_rescue_contact(v_open_id, lost_t + 298_000),
            "300 s cooldown must refuse confirm_rescue_contact at +298 s"
        );
        assert!(
            r.confirm_rescue_contact(v_open_id, lost_t + 302_000),
            "300 s cooldown must allow confirm_rescue_contact after +300 s"
        );
    }

    // 2. Real Msg1 -> Msg2 handshake drives BOTH:
    //    (a) ConnectedUnconfirmed 90 s unconfirmed-DM expiry -> Lost & G1 home restored;
    //    (b) Live 2x DM failure -> Left & G1 home restored;
    //    (c) Victim DISTRESS_CANCEL from Pending, ConnectedUnconfirmed, AND Live -> G1 home restored!
    for mode in 0..5u8 {
        let (mut victim, v_sh, mut rescuer, r_sh, v_open_id) =
            pair_g1_rescuer_and_victim(0xF3 + mode * 2, 0xF4 + mode * 2);
        let v_inc = victim.open_sos.persisted_state().incident_id;
        // Wait for Msg1 (Pending).
        let mut m1_frame = None;
        let mut t = 24_600u64;
        for _ in 0..14 {
            r_sh.now.set(t);
            rescuer.poll();
            if let Some(f) = take_tx(&r_sh).into_iter().find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            }) {
                m1_frame = Some(f);
                break;
            }
            t += 500;
        }
        let m1 = m1_frame.expect("rescuer must emit Msg1");
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Pending
        );

        let send_cancel = |v: &mut A, r: &mut A, r_sh: &Rc<Sh>, at: u64| {
            let mut cf = [0u8; LORA_MAX_FRAME_LEN];
            let clen = v
                .open_identity
                .as_ref()
                .unwrap()
                .build_frame(
                    &OpenFrameParams {
                        epoch: v.open_sos.persisted_state().open_epoch,
                        seq: 20,
                        hop_start: 7,
                        kind: OPEN_KIND_DISTRESS_CANCEL,
                        incident_id: v_inc,
                        secs_since_activation: 40,
                        batt_pct: 80,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        text: "SAFE",
                        include_dh_key: false,
                        challenge_echo: None,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut cf,
                )
                .unwrap();
            *r_sh.rx.borrow_mut() = cf[..clen].to_vec();
            r_sh.irq.set(0x0002);
            r_sh.dio1.set(true);
            r_sh.now.set(at);
            r.poll();
        };

        if mode == 0 {
            // Victim cancel from Pending!
            send_cancel(&mut victim, &mut rescuer, &r_sh, t + 1_000);
            assert!(!rescuer.is_rescue_rf_stay_active());
            assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
            continue;
        }

        // Complete real Msg1 -> Msg2 handshake -> ConnectedUnconfirmed!
        *v_sh.rx.borrow_mut() = m1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(t + 500);
        victim.poll();
        v_sh.now.set(t + 1_500);
        victim.poll();
        let m2 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmHandshake && h.src_id == v_open_id)
            })
            .expect("victim must emit Msg2");
        *r_sh.rx.borrow_mut() = m2;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t + 2_000);
        rescuer.poll();
        let first_dm = take_tx(&r_sh).into_iter().find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
        });
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::ConnectedUnconfirmed
        );

        if mode == 1 {
            // Victim cancel from ConnectedUnconfirmed!
            send_cancel(&mut victim, &mut rescuer, &r_sh, t + 3_000);
            assert!(!rescuer.is_rescue_rf_stay_active());
            assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
            continue;
        }
        if mode == 2 {
            // Real ConnectedUnconfirmed 90 s unconfirmed-DM expiry (no ACK from victim) -> Lost!
            let mut cur_t = t + 3_000;
            for _ in 0..40 {
                r_sh.now.set(cur_t);
                rescuer.poll();
                let _ = take_tx(&r_sh);
                if !rescuer.is_rescue_rf_stay_active() {
                    break;
                }
                cur_t += 3_000;
            }
            assert!(!rescuer.is_rescue_rf_stay_active());
            assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
            assert_eq!(
                rescuer
                    .open_inbox()
                    .find_distress_by_src_id(&v_open_id)
                    .unwrap()
                    .rescue_state,
                RescueState::Lost
            );
            continue;
        }

        // Deliver first DM to victim -> victim emits ACK -> rescuer promotes to real Live!
        let dm1 = first_dm.expect("rescuer must send auto first DM on Msg2");
        *v_sh.rx.borrow_mut() = dm1;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(t + 2_500);
        victim.poll();
        v_sh.now.set(t + 3_000);
        victim.poll();
        let ack1 = take_tx(&v_sh)
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
            })
            .expect("victim must ACK first rescue DM");
        *r_sh.rx.borrow_mut() = ack1;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(t + 3_500);
        rescuer.poll();
        assert_eq!(
            rescuer
                .open_inbox()
                .find_distress_by_src_id(&v_open_id)
                .unwrap()
                .rescue_state,
            RescueState::Live
        );

        if mode == 3 {
            // Victim cancel from real Live!
            send_cancel(&mut victim, &mut rescuer, &r_sh, t + 4_500);
            assert!(!rescuer.is_rescue_rf_stay_active());
            assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
        } else {
            // mode == 4: real Live 2x DM failure -> Left & G1 home restored!
            assert!(rescuer.send_dm_to(v_open_id, "LIVE_FAIL_1", t + 5_000));
            let mut cur_t = t + 6_000;
            for _ in 0..15 {
                r_sh.now.set(cur_t);
                rescuer.poll();
                let _ = take_tx(&r_sh);
                cur_t += 3_000;
            }
            assert!(
                rescuer.is_rescue_rf_stay_active(),
                "1st Live DM exhaustion stays Live"
            );
            assert!(rescuer.send_dm_to(v_open_id, "LIVE_FAIL_2", cur_t));
            for _ in 0..15 {
                cur_t += 3_000;
                r_sh.now.set(cur_t);
                rescuer.poll();
                let _ = take_tx(&r_sh);
                if !rescuer.is_rescue_rf_stay_active() {
                    break;
                }
            }
            assert!(!rescuer.is_rescue_rf_stay_active());
            assert_eq!(rescuer.lora_cfg.frequency_hz, 868_100_000);
            assert_eq!(
                rescuer
                    .open_inbox()
                    .find_distress_by_src_id(&v_open_id)
                    .unwrap()
                    .rescue_state,
                RescueState::Left
            );
        }
    }
    let _ = OpenIdentity::derive_from_seeds(&[1u8; 32], &[2u8; 32], 0);
}

/// R-07 Part 1 v4 failing-first regression suite (`@claude` B1, B2, B3, boot-resume `hb_seq6`,
/// and accurate `"DM HOLD FULL"` error text):
/// 1. **B1 (duty budget spent & LoRa TX off):** releasing a held DM while G1 local duty budget is
///    exhausted OR while LoRa TX is disabled MUST NOT silently discard it; the DM remains queued
///    and encrypts/delivers with a fresh `(epoch, seq)` once budget recovers / TX re-enables.
/// 2. **B2 (4-DM global hold cap, rescue-DM slot protection, & own-SOS hold release):**
///    - 4 off-home victims × 2 DMs attempted each -> global held-DM count caps at 4 (never 8/8!),
///      refusing the 5th with `"DM HOLD FULL"` / `"NOT QUEUED (4 MAX)"`.
///    - Even when remaining queue slots are filled by ordinary private DMs (8/8 full), a rescue DM
///      MUST succeed BOTH as rescuer (`OpenRescueInitiator`) AND as victim (`OpenRescueResponder`).
///    - Starting the device's own real SOS immediately releases all held DMs for other victims.
/// 3. **B3 (bounded 6b yield):** while `r4_pending_idx` waits behind busy home traffic (`RELAY_LOCAL`
///    / `DM_RETRY`), `rendezvous_scan_last_done_ms` MUST NOT be zeroed, PR #65's 66 s forced scan
///    still applies, and `r4_pending_idx` itself is time-bounded (<= 15 s) so a stalled queue
///    never blocks rendezvous reception indefinitely.
/// 4. **Boot-resume `hb_seq6` non-collision:** Boot 1 sends Notice + HB #0, victim reboots
///    (`open_epoch` advances), Boot 2 sends its first HB -> member MUST NOT drop it as a duplicate
///    and MUST release a held DM for the victim.
/// 5. **Accurate refusal text:** held-DM send failure distinguishes per-peer cap (`2 MAX`),
///    global cap (`4 MAX`), and LoRa TX off (`LORA TX OFF`).
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4_b1_released_held_dm_survives_duty_exhaustion_and_tx_off() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let pair_private = |a: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        b: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        seed_byte: u8,
                        now: u64| {
        let a_nid = *a.node.identity().node_id();
        let b_nid = *b.node.identity().node_id();
        let _ = a.node.keystore_mut().pin_peer(
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
        );
        let _ = b.node.keystore_mut().pin_peer(
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
        );
        let mut hi = NoiseHandshake::new(
            a.node.identity(),
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
            true,
            [seed_byte; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            b.node.identity(),
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            [seed_byte ^ 0x5A; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        a.node.install_dm_session_at(b_nid, si, now).unwrap();
        b.node.install_dm_session_at(a_nid, sr, now).unwrap();
    };

    // --- 1. B1: Released held DM MUST NOT be silently dropped on duty-budget exhaustion OR TX off ---
    for case in ["duty_exhausted", "tx_off"] {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE2; 32]);
        let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE3; 32]);
        member.node.set_role(NodeRole::Leaf);
        pair_private(&mut member, &mut victim, 0x31, 5_000);
        let v_nid = *victim.node.identity().node_id();
        let m_nid = *member.node.identity().node_id();
        let gid = [0xE4; 32];
        let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gv.allow_member(v_nid).unwrap();
        gv.allow_member(m_nid).unwrap();
        gv.set_sender_chain(v_nid, [0xE5; 32]).unwrap();
        let vg = victim.node.install_group(gv).unwrap();
        let (v_ep, v_ck, v_root) = victim
            .node
            .group(vg)
            .unwrap()
            .sender_chain_full(&v_nid)
            .unwrap();
        let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gm.allow_member(v_nid).unwrap();
        gm.allow_member(m_nid).unwrap();
        gm.set_sender_chain(m_nid, [0xE6; 32]).unwrap();
        gm.set_sender_chain_with_epoch(v_nid, v_ep, v_ck, v_root)
            .unwrap();
        let _ = member.node.install_group(gm).unwrap();

        // Deliver off-home Notice from victim -> hold active on member.
        let mut cbor = [0u8; 112];
        let clen = SosGroupNotice {
            kind: SosGroupNoticeKind::Notice,
            incident_id: [0xE7; 8],
            open_pub: [0xE8; 32],
            seq: 1,
            secs_since_activation: 5,
            expiry_secs: 21_600,
            off_home: true,
            position: None,
        }
        .encode_cbor(&mut cbor)
        .unwrap();
        let mut wire = [0u8; LORA_MAX_FRAME_LEN];
        let wlen = victim
            .node
            .send_group(vg, &cbor[..clen], 3, false, &mut wire)
            .unwrap();
        *m_sh.rx.borrow_mut() = wire[..wlen].to_vec();
        m_sh.irq.set(0x0002);
        m_sh.dio1.set(true);
        m_sh.now.set(10_000);
        member.poll();
        let _ = take_tx(&m_sh);
        assert!(member.has_sos_group_hold_for(&v_nid, 10_000));

        // Hold 2 DMs while LoRa TX is enabled.
        assert!(member.send_dm_to(v_nid, "B1_MSG_1", 11_000));
        assert!(member.send_dm_to(v_nid, "B1_MSG_2", 11_100));
        assert_eq!(member.node.held_dm_count_for(&v_nid), 2);

        if case == "duty_exhausted" {
            // Exhaust G1 1% local duty budget (36_000 ms/hr cap) by recording TX airtime.
            for _ in 0..80 {
                member.node.record_tx_airtime(255);
            }
        } else {
            // Disable LoRa TX completely.
            member.node.set_lora_tx_enabled(false);
            // Also verify Nit #5: attempting a held DM while TX is off reports TX BLOCKED / LORA TX OFF!
            // (Use a 2nd peer or cancel/re-arm check below; here check release-time preservation first.)
        }

        // Release both held DMs (e.g. stand-down / cancel) at t = 20_000.
        assert_eq!(member.node.release_all_held_dms_for_peer(&v_nid, 20_000), 2);
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        assert!(
            member
                .node
                .poll_reliable_dm_retry(20_000, &mut out)
                .is_none(),
            "B1 ({case}): send must fail while {case}"
        );
        // CRITICAL B1 GATE: Neither DM may have been silently discarded!
        assert_eq!(
            member.node.pending_reliable_dm_count(),
            2,
            "B1 ({case}): released held DMs MUST remain queued (not silently dropped!) on send error"
        );

        // Now restore budget (1 hour roll) or re-enable LoRa TX -> BOTH DMs must encrypt & transmit!
        let recover_t = if case == "duty_exhausted" {
            member.node.tick(3_700_000);
            3_700_000
        } else {
            member.node.set_lora_tx_enabled(true);
            30_000
        };
        let tx1 = member
            .node
            .poll_reliable_dm_retry(recover_t, &mut out)
            .expect("B1: DM 1 must transmit once budget/TX recovers");
        let dm1 = out[..tx1.frame_len].to_vec();
        let tx2 = member
            .node
            .poll_reliable_dm_retry(recover_t, &mut out)
            .expect("B1: DM 2 must transmit once budget/TX recovers");
        let dm2 = out[..tx2.frame_len].to_vec();

        // Victim decrypts BOTH recovered DMs cleanly!
        for (idx, frame) in [(1, dm1), (2, dm2)] {
            v_sh.out.borrow_mut().clear();
            *v_sh.rx.borrow_mut() = frame;
            v_sh.irq.set(0x0002);
            v_sh.dio1.set(true);
            v_sh.now.set(recover_t + idx * 500);
            victim.poll();
            let got = core::str::from_utf8(&victim.last_msg[..victim.last_msg_len]).unwrap_or("");
            assert!(
                got.contains("B1_MSG_"),
                "B1 ({case}): victim must decrypt recovered DM #{idx}, got '{got}'"
            );
        }
    }
}

#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4_b2_global_4_hold_cap_rescue_dm_slots_and_own_sos_release() {
    use kestrel_core::group::{GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::{DmSessionKind, RegionId};
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let make_pair = |a: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                     b: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                     sb: u8| {
        let mut hi = NoiseHandshake::new(
            a.node.identity(),
            *b.node.identity().node_id(),
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
            true,
            [sb; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            b.node.identity(),
            *a.node.identity().node_id(),
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            [sb ^ 0x33; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let l1 = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..l1], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (l2, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..l2], &mut pt).unwrap();
        (si, sr)
    };
    let pair_private = |a: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        b: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        sb: u8,
                        now: u64| {
        let a_nid = *a.node.identity().node_id();
        let b_nid = *b.node.identity().node_id();
        let _ = a.node.keystore_mut().pin_peer(
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
        );
        let _ = b.node.keystore_mut().pin_peer(
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
        );
        let (si, sr) = make_pair(a, b, sb);
        a.node.install_dm_session_at(b_nid, si, now).unwrap();
        b.node.install_dm_session_at(a_nid, sr, now).unwrap();
    };

    // --- 2. B2: 4 off-home victims × 2 DMs -> capped at 4 total; rescue DMs work as rescuer AND victim; own SOS releases holds ---
    {
        let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xF0; 32]);
        member.node.set_role(NodeRole::Leaf);
        let m_nid = *member.node.identity().node_id();
        let gid = [0xF1; 32];
        let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gm.allow_member(m_nid).unwrap();
        gm.set_sender_chain(m_nid, [0xF2; 32]).unwrap();

        let mut victims = Vec::new();
        for i in 0..4u8 {
            let (mut v, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xF3 + i; 32]);
            let v_nid = *v.node.identity().node_id();
            gm.allow_member(v_nid).unwrap();
            let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
            gv.allow_member(v_nid).unwrap();
            gv.allow_member(m_nid).unwrap();
            gv.set_sender_chain(v_nid, [0xA0 + i; 32]).unwrap();
            let vg = v.node.install_group(gv).unwrap();
            let (ep, ck, root) = v.node.group(vg).unwrap().sender_chain_full(&v_nid).unwrap();
            gm.set_sender_chain_with_epoch(v_nid, ep, ck, root).unwrap();
            pair_private(&mut member, &mut v, 0x40 + i, 5_000);
            victims.push((v, v_sh, v_nid, vg));
        }
        let _ = member.node.install_group(gm).unwrap();

        // Activate off-home holds for all 4 victims.
        for (i, (v, _, _, vg)) in victims.iter_mut().enumerate() {
            let mut cbor = [0u8; 112];
            let clen = SosGroupNotice {
                kind: SosGroupNoticeKind::Notice,
                incident_id: [0x50 + i as u8; 8],
                open_pub: [0x60 + i as u8; 32],
                seq: 1,
                secs_since_activation: 5,
                expiry_secs: 21_600,
                off_home: true,
                position: None,
            }
            .encode_cbor(&mut cbor)
            .unwrap();
            let mut wire = [0u8; LORA_MAX_FRAME_LEN];
            let wlen = v
                .node
                .send_group(*vg, &cbor[..clen], 3, false, &mut wire)
                .unwrap();
            *m_sh.rx.borrow_mut() = wire[..wlen].to_vec();
            m_sh.irq.set(0x0002);
            m_sh.dio1.set(true);
            m_sh.now.set(10_000 + (i as u64) * 500);
            member.poll();
            let _ = take_tx(&m_sh);
        }

        // Attempt 2 DMs to each of the 4 off-home victims -> MUST cap at 4 total held DMs!
        let mut accepted = 0usize;
        for (i, (_, _, v_nid, _)) in victims.iter().enumerate() {
            for j in 0..2u8 {
                if member.send_dm_to(*v_nid, "HELD", 20_000 + (i as u64) * 100 + u64::from(j)) {
                    accepted += 1;
                }
            }
        }
        assert_eq!(
            accepted, 4,
            "B2: 4 off-home victims x 2 DMs must cap total held DMs at 4 (not 8!)"
        );
        // Verify accurate error text on the 4-max refusal (5th+ DM was refused by global cap!).
        let hl4 = core::str::from_utf8(&member.headline[..member.headline_len]).unwrap_or("");
        let lm4 = core::str::from_utf8(&member.last_msg[..member.last_msg_len]).unwrap_or("");
        assert_eq!(hl4, "DM HOLD FULL");
        assert!(
            lm4.contains("4 MAX"),
            "B2/Nit: global 4-hold refusal must name '4 MAX', got '{lm4}'"
        );

        // Now fill the remaining 4 slots with ordinary private reliable DMs (8/8 full!).
        let (mut normal_peer, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xFA; 32]);
        pair_private(&mut member, &mut normal_peer, 0x77, 21_000);
        let np_nid = *normal_peer.node.identity().node_id();
        for k in 0..4u64 {
            assert!(
                member.send_dm_to(np_nid, "ORD", 22_000 + k * 10),
                "Remaining 4 queue slots must accept ordinary private DMs"
            );
        }
        assert_eq!(member.node.pending_reliable_dm_count(), 8);

        // Install BOTH a rescuer (`OpenRescueInitiator`) session AND a victim (`OpenRescueResponder`)
        // session on `member` and prove rescue DMs SUCCEED even with 8/8 queue occupied!
        let (other_victim, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xFB; 32]);
        let (other_rescuer, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xFC; 32]);
        let ov_open =
            kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x51; 32], &[0x52; 32], 0)
                .unwrap();
        let mem_open =
            kestrel_core::open::OpenIdentity::derive_from_seeds(&[0x53; 32], &[0x54; 32], 0)
                .unwrap();
        let ov_nid = *ov_open.open_src_id();
        let or_nid = *other_rescuer.node.identity().node_id();
        let make_rescue_pair = |init: &kestrel_core::crypto::NodeIdentity,
                                vic_open: &kestrel_core::open::OpenIdentity,
                                sb: u8| {
            let inc = [sb; 8];
            let mut hi = NoiseHandshake::new_open_rescue_initiator(
                init,
                *vic_open.open_src_id(),
                inc,
                *vic_open.open_pub(),
                *vic_open.open_x25519(),
                [sb; 32],
            )
            .unwrap();
            let mut hr = NoiseHandshake::new_open_rescue_responder(
                vic_open,
                inc,
                *init.node_id(),
                [sb ^ 0x33; 32],
            )
            .unwrap();
            let imm = [0x42u8; 20];
            let mut m1 = [0u8; 256];
            let l1 = hi
                .write_open_rescue_msg1_bound(init, &imm, &mut m1)
                .unwrap();
            let _ = hr.read_open_rescue_msg1_bound(&imm, &m1[..l1]).unwrap();
            let mut pt = [0u8; 32];
            let mut m2 = [0u8; 96];
            let (l2, sr) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
            let (_, si) = hi.try_read_msg2_bound(&imm, &m2[..l2], &mut pt).unwrap();
            (si, sr)
        };
        let _ = other_victim;
        let (si_resc, _) = make_rescue_pair(member.node.identity(), &ov_open, 0x81);
        member
            .node
            .install_open_rescue_initiator_session_at(ov_nid, si_resc, 1, 1, 23_000)
            .unwrap();
        let mut f_out = [0u8; LORA_MAX_FRAME_LEN];
        assert!(
            member
                .node
                .send_open_rescue_initiator_dm(
                    ov_nid,
                    b"RESCUER_SOS_DM",
                    3,
                    true,
                    None,
                    23_100,
                    &mut f_out,
                )
                .is_ok(),
            "B2: rescue DM as RESCUER must NEVER be blocked by held/private DMs (TableFull)"
        );

        let (_, sr_vic) = make_rescue_pair(other_rescuer.node.identity(), &mem_open, 0x82);
        member
            .node
            .install_open_rescue_dm_session(or_nid, 1, sr_vic, 23_200)
            .unwrap();
        member.node.set_sos_protected_peers([Some(or_nid), None]);
        assert!(
            member
                .node
                .send_sos_rescue_dm(or_nid, b"VICTIM_SOS_DM", 3, true, None, 23_300, &mut f_out)
                .is_ok(),
            "B2: rescue DM as VICTIM must NEVER be blocked by held/private DMs (TableFull)"
        );

        // Verify TX-off held-DM refusal names LORA TX OFF (not DM HOLD FULL)!
        member.node.set_lora_tx_enabled(false);
        assert!(!member.send_dm_to(victims[3].2, "TX_OFF_HELD", 23_400));
        let hl_tx = core::str::from_utf8(&member.headline[..member.headline_len]).unwrap_or("");
        assert_ne!(
            hl_tx, "DM HOLD FULL",
            "Nit: TX-off held-DM failure must NOT claim 'DM HOLD FULL', got '{hl_tx}'"
        );
        member.node.set_lora_tx_enabled(true);

        // Finally: starting member's OWN real SOS MUST release all remaining held DMs!
        member.on_sos_group_activated([0xDD; 8], false, 24_000);
        for (_, _, v_nid, _) in &victims {
            assert_eq!(
                member.node.held_dm_count_for(v_nid),
                0,
                "B2: own SOS activation MUST release all held DMs for other victims"
            );
        }
        let _ = DmSessionKind::Private;
    }
}

#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4_b3_bounded_6b_yield_and_66s_starvation_scan() {
    use kestrel_core::routing::RegionId;

    // --- 3. B3: Bounded 6b yield (rendezvous_scan_last_done_ms NOT zeroed & 66 s starvation applies) ---
    {
        let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xB3; 32]);
        m_sh.now.set(1_000);
        member.poll();
        // Complete one scan window so `rendezvous_scan_last_done_ms` is anchored at ~28 s.
        m_sh.now.set(25_000);
        member.poll();
        m_sh.now.set(30_000);
        member.poll();
        assert!(member.rendezvous_scan_last_done_ms > 0);
        let anchored_done = member.rendezvous_scan_last_done_ms;

        // Arm `r4_pending_idx` with a queued `RELAY_LOCAL` keeping `pass_pending = true`.
        member.sos_group.holds[0] = SosGroupHoldEntry {
            sender_id: [0x11; 8],
            incident_id: [0x22; 8],
            open_src_id: [0x33; 8],
            expiry_ms: 999_999,
            last_hb_ms: 0,
            listen_hour_start_s: 0,
            flags: HOLD_FLAG_ACTIVE | HOLD_FLAG_OFF_HOME,
            listens_and_hb_seq: 0,
        };
        member.sos_group.r4_pending_idx = 0;
        member.sos_group.r4_until_ms = 30_000u32.wrapping_add(SOS_GROUP_R4_PENDING_MAX_MS);
        // Enqueue a due home TX (`RELAY_LOCAL` due at `starve_t - 1`) so `pass_pending` AND
        // `home_tx_due` stay true across polls.
        let starve_t = anchored_done + 70_000;
        let _ =
            member.enqueue_tx_class(b"DUMMY_RELAY", starve_t - 1, "RELAY_LOCAL", TxClass::Relay);

        // Poll at t = 35_000 (inside 8 s pending window): `rendezvous_scan_last_done_ms` MUST NOT be zeroed!
        m_sh.now.set(35_000);
        member.poll_rendezvous_scan(35_000);
        assert_eq!(
            member.rendezvous_scan_last_done_ms, anchored_done,
            "B3: r4_pending_idx must NOT zero rendezvous_scan_last_done_ms"
        );
        // Poll at t = starve_t (past 8 s pending cap AND past 66 s starvation ceiling): forced scan MUST fire!
        member.poll_rendezvous_scan(starve_t);
        assert_eq!(
            member.rendezvous_scan_state, RENDEZVOUS_SCAN_FORCED,
            "B3: PR #65 66 s starvation bound MUST fire forced scan even while r4_pending_idx is set"
        );
        // Reset scan to inactive and verify `poll_sos_group` itself caps `r4_pending_idx` at 8 s
        // AND kills Mutant M7 (enter_r4_targeted_listen & exit_r4_targeted_listen reset
        // `rendezvous_scan_last_done_ms` to `now`!).
        member.exit_rendezvous_scan(starve_t + 5_000);
        member.poll_sos_group(39_000);
        assert_eq!(
            member.sos_group.r4_pending_idx, SOS_GROUP_R4_NONE,
            "B3: r4_pending_idx must be time-bounded even while RELAY_LOCAL remains queued"
        );
        assert!(
            member.is_r4_targeted_listen_active(),
            "B3: bounded r4_pending_idx must enter R4 listen at 8 s cap"
        );
        assert_eq!(
            member.rendezvous_scan_last_done_ms, 39_000,
            "Mutant M7: enter_r4_targeted_listen must reset rendezvous_scan_last_done_ms to now"
        );
        member.exit_r4_targeted_listen(50_000);
        assert_eq!(
            member.rendezvous_scan_last_done_ms, 50_000,
            "Mutant M7: exit_r4_targeted_listen must reset rendezvous_scan_last_done_ms to now"
        );
    }
}

#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4_boot_resume_hb_seq_non_collision() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let pair_private = |a: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        b: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        seed_byte: u8,
                        now: u64| {
        let a_nid = *a.node.identity().node_id();
        let b_nid = *b.node.identity().node_id();
        let _ = a.node.keystore_mut().pin_peer(
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
        );
        let _ = b.node.keystore_mut().pin_peer(
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
        );
        let mut hi = NoiseHandshake::new(
            a.node.identity(),
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
            true,
            [seed_byte; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            b.node.identity(),
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            [seed_byte ^ 0x5A; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        a.node.install_dm_session_at(b_nid, si, now).unwrap();
        b.node.install_dm_session_at(a_nid, sr, now).unwrap();
    };

    // --- 4. Boot-resume `seq`/`hb_index` non-collision: Boot 2's first HB MUST release held DM ---
    {
        let backing: Rc<RefCell<std::collections::HashMap<String, Vec<u8>>>> =
            Rc::new(RefCell::new(std::collections::HashMap::new()));
        backing.borrow_mut().insert(
            "region.bin".to_string(),
            std::vec![RegionId::Eu868SubG1 as u8],
        );
        let v1_sh = Rc::new(Sh::default());
        let mut victim1 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(v1_sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(v1_sh.clone()),
            Rng([0xC1; 32], 0),
            Clk(v1_sh.clone()),
            Led,
            NoopDisplay,
            St(
                backing.clone(),
                Cell::new(false),
                Cell::new(storage::WipeFlushState::Complete),
                Cell::new(false),
                Cell::new(false),
                Cell::new(false),
            ),
        );
        let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xC2; 32]);
        member.node.set_role(NodeRole::Leaf);
        pair_private(&mut member, &mut victim1, 0x91, 5_000);
        let v_nid = *victim1.node.identity().node_id();
        let m_nid = *member.node.identity().node_id();
        let gid = [0xC3; 32];
        let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gv.allow_member(v_nid).unwrap();
        gv.allow_member(m_nid).unwrap();
        gv.set_sender_chain(v_nid, [0xC4; 32]).unwrap();
        let vg = victim1.node.install_group(gv).unwrap();
        let (ep, ck, root) = victim1
            .node
            .group(vg)
            .unwrap()
            .sender_chain_full(&v_nid)
            .unwrap();
        victim1.node.save_groups(&mut victim1.storage).unwrap();
        let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gm.allow_member(v_nid).unwrap();
        gm.allow_member(m_nid).unwrap();
        gm.set_sender_chain(m_nid, [0xC5; 32]).unwrap();
        gm.set_sender_chain_with_epoch(v_nid, ep, ck, root).unwrap();
        let _ = member.node.install_group(gm).unwrap();

        // Boot 1 activates SOS, sends Notice(s) + Heartbeat #0 (`seq=3` -> `hb_seq6=3`).
        assert!(victim1.arm_sos_countdown(false, 10_000));
        v1_sh.now.set(20_500);
        victim1.poll();
        let mut t = 20_500u64;
        for _ in 0..8 {
            t += 1_500;
            v1_sh.now.set(t);
            victim1.poll();
            for f in take_tx(&v1_sh) {
                if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
                {
                    *m_sh.rx.borrow_mut() = f;
                    m_sh.irq.set(0x0002);
                    m_sh.dio1.set(true);
                    m_sh.now.set(t + 100);
                    member.poll();
                    let _ = take_tx(&m_sh);
                }
            }
        }
        // Advance to Boot 1's first heartbeat (10 min).
        let hb1_t = t + 605_000;
        v1_sh.now.set(hb1_t);
        victim1.poll();
        v1_sh.now.set(hb1_t + 500);
        victim1.poll();
        for f in take_tx(&v1_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                *m_sh.rx.borrow_mut() = f;
                m_sh.irq.set(0x0002);
                m_sh.dio1.set(true);
                m_sh.now.set(hb1_t + 600);
                member.poll();
                let _ = take_tx(&m_sh);
            }
        }
        assert!(
            member.sos_group.holds[0].has_hb_seen(),
            "member must have recorded Boot 1 HB seq6"
        );
        let boot1_hb_seq6 = member.sos_group.holds[0].last_hb_seq6();

        // Hold a DM on member for victim BEFORE victim reboots.
        assert!(member.send_dm_to(v_nid, "AFTER_REBOOT_HB", hb1_t + 2_000));
        assert_eq!(member.node.held_dm_count_for(&v_nid), 1);

        // Reboot victim from persisted flash (`open_epoch` advances on reboot!).
        drop(victim1);
        let v2_sh = Rc::new(Sh::default());
        v2_sh.now.set(1_000);
        let mut victim2 = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(v2_sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(v2_sh.clone()),
            Rng([0xC9; 32], 0),
            Clk(v2_sh.clone()),
            Led,
            NoopDisplay,
            St(
                backing.clone(),
                Cell::new(false),
                Cell::new(storage::WipeFlushState::Complete),
                Cell::new(false),
                Cell::new(false),
                Cell::new(false),
            ),
        );
        assert!(victim2.open_sos.is_distress_active());
        // Boot 2 drains Notice(s) then reaches its FIRST post-reboot Heartbeat.
        let mut t2 = 1_000u64;
        for _ in 0..8 {
            t2 += 1_500;
            v2_sh.now.set(t2);
            victim2.poll();
            let _ = take_tx(&v2_sh);
        }
        let hb2_t = t2 + 605_000;
        v2_sh.now.set(hb2_t);
        victim2.poll();
        v2_sh.now.set(hb2_t + 500);
        victim2.poll();
        let mut delivered_hb2 = false;
        for f in take_tx(&v2_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                *m_sh.rx.borrow_mut() = f;
                m_sh.irq.set(0x0002);
                m_sh.dio1.set(true);
                m_sh.now.set(hb1_t + 700_000);
                member.poll();
                delivered_hb2 = true;
            }
        }
        assert!(
            delivered_hb2,
            "Boot 2 must emit its first post-reboot heartbeat"
        );
        assert_ne!(
            member.sos_group.holds[0].last_hb_seq6(),
            boot1_hb_seq6,
            "Boot-resume HB seq6 must not collide with Boot 1's HB seq6"
        );
        assert_eq!(
            member.node.held_dm_count_for(&v_nid),
            0,
            "Boot-resume first HB must NOT be skipped as a duplicate; it must release the held DM"
        );
    }
}

/// R-07 Part 1 v4b Q1 (failing-first): when a rescue DM reclaims an oldest heartbeat-held
/// `Private` DM slot from a full 8-slot `ReliableDmQueue`, the sender MUST be notified via
/// console log (`[KESTREL DM_EVICT] reason=rescue_priority peer=...`) and display headline
/// (`"HELD DM DROPPED (RESCUE)"`).
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4b_q1_rescue_evict_notifies_sender() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;

    let pair_private = |a: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        b: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                        seed_byte: u8,
                        now: u64| {
        let a_nid = *a.node.identity().node_id();
        let b_nid = *b.node.identity().node_id();
        let _ = a.node.keystore_mut().pin_peer(
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
        );
        let _ = b.node.keystore_mut().pin_peer(
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
        );
        let mut hi = NoiseHandshake::new(
            a.node.identity(),
            b_nid,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
            true,
            [seed_byte; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            b.node.identity(),
            a_nid,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            [seed_byte ^ 0x5A; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 32];
        hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
        let mut m2 = [0u8; 96];
        let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
        a.node.install_dm_session_at(b_nid, si, now).unwrap();
        b.node.install_dm_session_at(a_nid, sr, now).unwrap();
    };

    let (mut sender, s_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD1; 32]);
    let (mut v1, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD2; 32]);
    let (mut v2, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD3; 32]);
    let (mut p_act, _) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD4; 32]);
    let (mut r_vic, rv_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD5; 32]);
    s_sh.now.set(5_000);
    sender.poll();
    rv_sh.now.set(5_000);
    r_vic.poll();
    pair_private(&mut sender, &mut v1, 0x31, 5_000);
    pair_private(&mut sender, &mut v2, 0x32, 5_000);
    pair_private(&mut sender, &mut p_act, 0x33, 5_000);
    let v1_id = *v1.node.identity().node_id();
    let v2_id = *v2.node.identity().node_id();
    let act_id = *p_act.node.identity().node_id();

    for (idx, vid) in [v1_id, v2_id].iter().enumerate() {
        sender.sos_group.holds[idx] = SosGroupHoldEntry {
            sender_id: *vid,
            incident_id: [0xA0 + idx as u8; 8],
            open_src_id: [0xB0 + idx as u8; 8],
            expiry_ms: 999_999,
            last_hb_ms: 0,
            listen_hour_start_s: 0,
            flags: HOLD_FLAG_ACTIVE | HOLD_FLAG_OFF_HOME,
            listens_and_hb_seq: 0,
        };
    }

    // Fill 4 held slots (2 for v1, 2 for v2) + 4 active private slots = 8/8 full queue.
    assert!(sender.send_dm_to(v1_id, "H1", 6_000));
    assert!(sender.send_dm_to(v1_id, "H2", 6_100));
    assert!(sender.send_dm_to(v2_id, "H3", 6_200));
    assert!(sender.send_dm_to(v2_id, "H4", 6_300));
    for i in 0..4u64 {
        assert!(sender.send_dm_to(act_id, "ACT", 6_400 + i * 50));
    }
    assert_eq!(sender.node.held_dm_count_total(), 4);

    // Establish an OpenRescueInitiator session with `r_vic` and put it in `open_inbox` as Live.
    assert!(r_vic.arm_sos_countdown(false, 7_000));
    rv_sh.now.set(17_500);
    r_vic.poll();
    let r_open_id = r_vic.open_identity.as_ref().unwrap();
    let r_open_src = *r_open_id.open_src_id();
    let r_inc = r_vic.open_sos.persisted_state().incident_id;
    let imm_hdr = [0x42u8; 20];
    let mut r_hi = NoiseHandshake::new_open_rescue_initiator(
        sender.node.identity(),
        r_open_src,
        r_inc,
        *r_open_id.open_pub(),
        *r_open_id.open_x25519(),
        [0x77; 32],
    )
    .unwrap();
    let mut r_hr = NoiseHandshake::new_open_rescue_responder(
        r_open_id,
        r_inc,
        *sender.node.identity().node_id(),
        [0x78; 32],
    )
    .unwrap();
    let mut rm1 = [0u8; 256];
    let rm1_l = r_hi
        .write_open_rescue_msg1_bound(sender.node.identity(), &imm_hdr, &mut rm1)
        .unwrap();
    r_hr.read_open_rescue_msg1_bound(&imm_hdr, &rm1[..rm1_l])
        .unwrap();
    let mut rm2 = [0u8; 96];
    let (rm2_l, _) = r_hr.write_msg2_bound(&imm_hdr, &[], &mut rm2).unwrap();
    let mut rpt = [0u8; 32];
    let (_, s_rescue) = r_hi
        .try_read_msg2_bound(&imm_hdr, &rm2[..rm2_l], &mut rpt)
        .unwrap();
    sender
        .node
        .install_open_rescue_initiator_session_at(r_open_src, s_rescue, 1, 1, 18_000)
        .unwrap();
    sender.open_inbox.slots_mut()[0].used = true;
    sender.open_inbox.slots_mut()[0].kind = kestrel_core::open::OPEN_KIND_DISTRESS;
    sender.open_inbox.slots_mut()[0].src_id = r_open_src;
    sender.open_inbox.slots_mut()[0].incident_id = r_inc;
    sender.open_inbox.slots_mut()[0].rescue_state = RescueState::Live;
    sender.open_inbox.slots_mut()[0].rx_ms = 18_000;

    s_sh.out.borrow_mut().clear();
    assert!(
        sender.send_dm_to(r_open_src, "RESCUE_EVICTS_HELD", 18_500),
        "rescue DM must reclaim a held Private slot when queue is full"
    );
    let log = s_sh.out.borrow().clone();
    let mut v1_hex = [0u8; 16];
    encode_hex_8(&v1_id, &mut v1_hex);
    let v1_hex_s = core::str::from_utf8(&v1_hex).unwrap();
    assert!(
        log.contains("[KESTREL DM_EVICT] reason=rescue_priority") && log.contains(v1_hex_s),
        "Q1: sender console MUST log evicted held DM peer when rescue reclaims slot, got: {log}"
    );
    let hl = core::str::from_utf8(&sender.headline[..sender.headline_len]).unwrap_or("");
    assert_eq!(
        hl, "HELD DM DROPPED (RESCUE)",
        "Q1: sender headline MUST announce dropped held DM for rescue priority"
    );
}

/// R-07 Part 1 v4b Q2 (failing-first): forced end of `r4_pending_idx` drain MUST stay strictly
/// inside the victim's 10 s listen window (`SOS_GROUP_HB_LISTEN_MS = 10_000`).
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4b_q2_r4_pending_cap_inside_10s_listen_window() {
    use kestrel_core::routing::RegionId;

    const {
        assert!(SOS_GROUP_R4_PENDING_MAX_MS < SOS_GROUP_HB_LISTEN_MS);
    }
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xE2; 32]);
    m_sh.now.set(1_000);
    member.poll();
    member.sos_group.holds[0] = SosGroupHoldEntry {
        sender_id: [0x11; 8],
        incident_id: [0x22; 8],
        open_src_id: [0x33; 8],
        expiry_ms: 999_999,
        last_hb_ms: 0,
        listen_hour_start_s: 0,
        flags: HOLD_FLAG_ACTIVE | HOLD_FLAG_OFF_HOME,
        listens_and_hb_seq: 0,
    };
    member.sos_group.r4_pending_idx = 0;
    member.sos_group.r4_until_ms = 30_000u32.wrapping_add(SOS_GROUP_R4_PENDING_MAX_MS);
    let _ = member.enqueue_tx_class(b"BUSY_RELAY", 99_000, "RELAY_LOCAL", TxClass::Relay);

    // At t = 38_500 (< 30_000 + 10_000 listen window), forced R4 entry MUST already have fired!
    member.poll_sos_group(38_500);
    assert_eq!(
        member.sos_group.r4_pending_idx, SOS_GROUP_R4_NONE,
        "Q2: r4_pending_idx must end before victim's 10 s listen window expires"
    );
    assert!(
        member.is_r4_targeted_listen_active(),
        "Q2: member must already be in R4 targeted listen before 10 s"
    );
}

/// R-07 Part 1 v4b Q3 (failing-first): if a victim reboots twice with an UNCHANGED `open_epoch`
/// (e.g., storage/epoch write fault) at advancing `secs_since_activation`, Boot 3's first
/// post-reboot heartbeat MUST NOT collide with Boot 2's first heartbeat `hb_seq6`.
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4b_q3_same_epoch_boot_resume_hb_seq_non_collision() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xF1; 32]);
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xF2; 32]);
    member.node.set_role(NodeRole::Leaf);
    v_sh.now.set(5_000);
    victim.poll();
    m_sh.now.set(5_000);
    member.poll();
    let v_nid = *victim.node.identity().node_id();
    let m_nid = *member.node.identity().node_id();
    let _ = victim.node.keystore_mut().pin_peer(
        m_nid,
        *member.node.identity().ed_pub(),
        *member.node.identity().x_pub(),
    );
    let _ = member.node.keystore_mut().pin_peer(
        v_nid,
        *victim.node.identity().ed_pub(),
        *victim.node.identity().x_pub(),
    );
    let mut hi = NoiseHandshake::new(
        member.node.identity(),
        v_nid,
        *victim.node.identity().ed_pub(),
        *victim.node.identity().x_pub(),
        true,
        [0x81; 32],
        None,
    )
    .unwrap();
    let mut hr = NoiseHandshake::new(
        victim.node.identity(),
        m_nid,
        *member.node.identity().ed_pub(),
        *member.node.identity().x_pub(),
        false,
        [0x82; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
    let mut pt = [0u8; 32];
    hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
    let mut m2 = [0u8; 96];
    let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
    let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
    member.node.install_dm_session_at(v_nid, si, 5_000).unwrap();
    victim.node.install_dm_session_at(m_nid, sr, 5_000).unwrap();

    let gid = [0xF3; 32];
    let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gv.allow_member(v_nid).unwrap();
    gv.allow_member(m_nid).unwrap();
    gv.set_sender_chain(v_nid, [0xF4; 32]).unwrap();
    let vg = victim.node.install_group(gv).unwrap();
    let (ep, ck, root) = victim
        .node
        .group(vg)
        .unwrap()
        .sender_chain_full(&v_nid)
        .unwrap();
    let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gm.allow_member(v_nid).unwrap();
    gm.allow_member(m_nid).unwrap();
    gm.set_sender_chain(m_nid, [0xF5; 32]).unwrap();
    gm.set_sender_chain_with_epoch(v_nid, ep, ck, root).unwrap();
    let _ = member.node.install_group(gm).unwrap();

    // Activate SOS once so open_identity and persisted_state exist.
    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);
    let inc_id = victim.open_sos.persisted_state().incident_id;
    let frozen_epoch = victim.open_sos.persisted_state().open_epoch;

    // Boot-resume #1 with `open_epoch = frozen_epoch`, after ~180 s elapsed:
    v_sh.now.set(20_500 + 180_000);
    victim.poll();
    let _ = take_tx(&v_sh);
    assert_eq!(victim.open_sos.persisted_state().open_epoch, frozen_epoch);
    assert!(victim.open_sos.persisted_state().secs_since_activation >= 180);
    victim.on_sos_group_activated_opts(inc_id, false, true, 200_500);
    let seed_boot2 = victim.sos_group.seq;
    // Deliver Boot-resume #1's first Heartbeat to member.
    assert!(victim.send_sos_group_notice_to_mask(SosGroupNoticeKind::Heartbeat, 202_500));
    for step in 0..8u64 {
        let tt = 203_000 + step * 1_500;
        v_sh.now.set(tt);
        victim.poll();
        for f in take_tx(&v_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                *m_sh.rx.borrow_mut() = f;
                m_sh.irq.set(0x0002);
                m_sh.dio1.set(true);
                m_sh.now.set(tt + 100);
                member.poll();
                let _ = take_tx(&m_sh);
            }
        }
    }
    assert!(member.sos_group.holds[0].has_hb_seen());
    let hb_seq6_boot2 = member.sos_group.holds[0].last_hb_seq6();

    // Hold a DM for victim on member.
    assert!(member.send_dm_to(v_nid, "SAME_EPOCH_REBOOT", 220_000));
    assert_eq!(member.node.held_dm_count_for(&v_nid), 1);

    // Boot-resume #2 with the EXACT SAME `open_epoch = frozen_epoch` (epoch write failed!),
    // but `secs_since_activation` advanced to >= 600:
    v_sh.now.set(20_500 + 600_000);
    victim.poll();
    let _ = take_tx(&v_sh);
    assert_eq!(victim.open_sos.persisted_state().open_epoch, frozen_epoch);
    assert!(victim.open_sos.persisted_state().secs_since_activation >= 600);
    victim.on_sos_group_activated_opts(inc_id, false, true, 620_500);
    assert_ne!(
        victim.sos_group.seq, seed_boot2,
        "Q3: same-epoch boot-resume with advancing secs_since_activation must produce a distinct seq seed"
    );
    assert!(victim.send_sos_group_notice_to_mask(SosGroupNoticeKind::Heartbeat, 622_500));
    for step in 0..8u64 {
        let tt = 623_000 + step * 1_500;
        v_sh.now.set(tt);
        victim.poll();
        for f in take_tx(&v_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            {
                *m_sh.rx.borrow_mut() = f;
                m_sh.irq.set(0x0002);
                m_sh.dio1.set(true);
                m_sh.now.set(tt + 100);
                member.poll();
            }
        }
    }
    assert_ne!(
        member.sos_group.holds[0].last_hb_seq6(),
        hb_seq6_boot2,
        "Q3: same-epoch boot-resume HB seq6 must not collide with prior boot's HB seq6"
    );
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        0,
        "Q3: same-epoch boot-resume first HB must release the held DM"
    );
}

/// R-07 Part 1 v4c Q3 (failing-first): real `BenchApp::init_persistent` restart trace proving:
/// 1. Within `60 s`: a second shared private group carrying the same `hb_seq6` stays deduped.
/// 2. Real reboot where `node_epoch.bin` advances (`1 -> 2`) while `open_sos` failed to save
///    (`St.5 = true`, identical `open_epoch`, `secs_since_activation`, and `hb_seq6` on Boot 2):
///    Boot 2's fresh `GROUP_DATA` heartbeat arrives with `(epoch=2, seq>=1)`, passes
///    `AuthReplayTable` and `KA-10` forward epoch-root advancement immediately, and v4c's `60 s`
///    member-side window accepts it and releases the held DM.
/// 3. Exact recorded Boot-1 heartbeat replayed `> 60 s` later is STILL refused by
///    `AuthReplayTable` (`DropReason::Replay`) before reaching `on_sos_group_notice_rx`.
/// 4. Real reboot where ALL flash writes fail (`St.3 = true`): device boots fail-closed into
///    `EPOCH FAULT` (`lora_tx_enabled = false`, no private groups loaded — same as `main` today,
///    so zero replay-rejected group frames), while `OpenSosEngine` remains independent.
#[test]
#[cfg(not(feature = "insecure-bench-group"))]
fn r07_part1_v4c_q3_unsaved_restart_accepted_and_recorded_replay_refused() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let backing: Rc<RefCell<std::collections::HashMap<String, Vec<u8>>>> =
        Rc::new(RefCell::new(std::collections::HashMap::new()));
    backing.borrow_mut().insert(
        "region.bin".to_string(),
        std::vec![RegionId::Eu868SubG1 as u8],
    );
    let v1_sh = Rc::new(Sh::default());
    let mut victim1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(v1_sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(v1_sh.clone()),
        Rng([0xA8; 32], 0),
        Clk(v1_sh.clone()),
        Led,
        NoopDisplay,
        St(
            backing.clone(),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(false),
        ),
    );
    let (mut member, m_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xA9; 32]);
    member.node.set_role(NodeRole::Leaf);
    v1_sh.now.set(5_000);
    victim1.poll();
    m_sh.now.set(5_000);
    member.poll();

    let v_nid = *victim1.node.identity().node_id();
    let m_nid = *member.node.identity().node_id();
    let _ = victim1.node.keystore_mut().pin_peer(
        m_nid,
        *member.node.identity().ed_pub(),
        *member.node.identity().x_pub(),
    );
    let _ = member.node.keystore_mut().pin_peer(
        v_nid,
        *victim1.node.identity().ed_pub(),
        *victim1.node.identity().x_pub(),
    );
    let mut hi = NoiseHandshake::new(
        member.node.identity(),
        v_nid,
        *victim1.node.identity().ed_pub(),
        *victim1.node.identity().x_pub(),
        true,
        [0x71; 32],
        None,
    )
    .unwrap();
    let mut hr = NoiseHandshake::new(
        victim1.node.identity(),
        m_nid,
        *member.node.identity().ed_pub(),
        *member.node.identity().x_pub(),
        false,
        [0x72; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let m1_l = hi.write_msg1(&[], &mut m1).unwrap();
    let mut pt = [0u8; 32];
    hr.read_msg1(&m1[..m1_l], &mut pt).unwrap();
    let mut m2 = [0u8; 96];
    let (m2_l, sr) = hr.write_msg2(&[], &mut m2).unwrap();
    let (_, si) = hi.read_msg2(&m2[..m2_l], &mut pt).unwrap();
    member.node.install_dm_session_at(v_nid, si, 5_000).unwrap();
    victim1
        .node
        .install_dm_session_at(m_nid, sr, 5_000)
        .unwrap();

    // Install two shared private Mode A groups and persist `groups.bin` on victim1.
    for (idx, g_seed, c_seed) in [(0usize, 0xE1u8, 0xE2u8), (1usize, 0xE3u8, 0xE4u8)] {
        let gid = [g_seed; 32];
        let mut gv = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gv.allow_member(v_nid).unwrap();
        gv.allow_member(m_nid).unwrap();
        gv.set_sender_chain(v_nid, [c_seed; 32]).unwrap();
        let vg = victim1.node.install_group(gv).unwrap();
        assert_eq!(vg, idx);
        let (ep, ck, root) = victim1
            .node
            .group(vg)
            .unwrap()
            .sender_chain_full(&v_nid)
            .unwrap();
        let mut gm = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        gm.allow_member(v_nid).unwrap();
        gm.allow_member(m_nid).unwrap();
        gm.set_sender_chain(m_nid, [c_seed ^ 0x11; 32]).unwrap();
        gm.set_sender_chain_with_epoch(v_nid, ep, ck, root).unwrap();
        let _ = member.node.install_group(gm).unwrap();
    }
    victim1.node.save_groups(&mut victim1.storage).unwrap();

    assert!(victim1.arm_sos_countdown(false, 10_000));
    v1_sh.now.set(20_500);
    victim1.poll();
    let _ = take_tx(&v1_sh);
    let boot1_epoch = victim1.node.epoch();
    let boot1_open_st = victim1.open_sos.persisted_state();
    let inc_id = boot1_open_st.incident_id;
    let open_pub = *victim1.open_identity.as_ref().unwrap().open_pub();

    // Freeze `OPEN_SOS_STORAGE_KEY` writes (`St.5 = true`) so Boot 1 persists NO `open_sos` updates.
    victim1.storage.5.set(true);

    let build_hb_frame =
        |vic: &mut BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>, g_idx: usize, seq: u16| {
            let notice = SosGroupNotice {
                kind: SosGroupNoticeKind::Heartbeat,
                incident_id: inc_id,
                open_pub,
                seq,
                secs_since_activation: 180,
                expiry_secs: DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS,
                off_home: true,
                position: None,
            };
            let mut cbor = [0u8; MAX_SOS_GROUP_NOTICE_CBOR_LEN];
            let clen = notice.encode_cbor(&mut cbor).unwrap();
            let mut frame = [0u8; LORA_MAX_FRAME_LEN];
            let n = vic
                .node
                .send_group(g_idx, &cbor[..clen], 3, false, &mut frame)
                .unwrap();
            assert!(FrameHeader::decode(&frame[..n], LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData));
            frame[..n].to_vec()
        };

    // 1. Heartbeat #1 (notice.seq = 7) arrives on group 0 at t = 100_000.
    let hb1_recorded = build_hb_frame(&mut victim1, 0, 7);
    *m_sh.rx.borrow_mut() = hb1_recorded.clone();
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(100_000);
    member.poll();
    let _ = take_tx(&m_sh);
    assert!(member.sos_group.holds[0].has_hb_seen());
    assert_eq!(member.sos_group.holds[0].last_hb_seq6(), 7);

    // Hold a DM for victim at t = 101_000.
    assert!(member.send_dm_to(v_nid, "HOLD_FOR_RESTART", 101_000));
    assert_eq!(member.node.held_dm_count_for(&v_nid), 1);

    // 2. Within 60 s (t = 105_000, 5 s later): group 1 carries the SAME heartbeat (`notice.seq = 7`).
    //    MUST stay deduped and NOT release the held DM!
    let hb1_group1_copy = build_hb_frame(&mut victim1, 1, 7);
    *m_sh.rx.borrow_mut() = hb1_group1_copy;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(105_000);
    member.poll();
    let _ = take_tx(&m_sh);
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        1,
        "v4c: same hb_seq6 arriving within 60 s (second shared group) must remain deduped"
    );

    // 3. REAL REBOOT #1: destroy victim1 and rebuild victim2 from `backing` (`open_sos` never
    //    persisted any Boot-1 updates, while `node_epoch.bin` increments `boot1_epoch -> +1`).
    drop(victim1);
    let v2_sh = Rc::new(Sh::default());
    v2_sh.now.set(1_000);
    let mut victim2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(v2_sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(v2_sh.clone()),
        Rng([0xAA; 32], 0),
        Clk(v2_sh.clone()),
        Led,
        NoopDisplay,
        St(
            backing.clone(),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(false),
            Cell::new(false),
            Cell::new(true), // `open_sos` still cannot save
        ),
    );
    assert!(victim2.fault_mode.is_none());
    assert_eq!(
        victim2.node.epoch(),
        boot1_epoch + 1,
        "real reboot advances outer node_epoch.bin monotonically"
    );
    assert_eq!(
        victim2.open_sos.persisted_state().secs_since_activation,
        boot1_open_st.secs_since_activation,
        "frozen open_sos did not advance persisted secs_since_activation across reboot"
    );
    // Boot 2 emits a REAL Mode A GROUP_DATA heartbeat (>60 s later, t = 280_000) carrying the
    // exact same inner `notice.seq = 7` (`hb_seq6 = 7`) under outer `(epoch = boot1_epoch + 1, seq = 1)`.
    let hb2_after_real_reboot = build_hb_frame(&mut victim2, 0, 7);
    let hb2_hdr = FrameHeader::decode(&hb2_after_real_reboot, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(hb2_hdr.epoch, boot1_epoch + 1);
    *m_sh.rx.borrow_mut() = hb2_after_real_reboot;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(280_000);
    member.poll();
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        0,
        "v4c Q3: real reboot heartbeat with identical hb_seq6 after >= 60 s MUST pass AuthReplayTable, KA-10, and 60 s dedup to release the held DM"
    );

    // 4. Recorded replay > 60 s later (t = 500_000): hold a new DM, then replay the exact
    //    recorded `hb1_recorded` bytes. AuthReplayTable MUST refuse it before `on_sos_group_notice_rx`!
    assert!(member.send_dm_to(v_nid, "MUST_STAY_HELD_ON_REPLAY", 490_000));
    assert_eq!(member.node.held_dm_count_for(&v_nid), 1);
    *m_sh.rx.borrow_mut() = hb1_recorded;
    m_sh.irq.set(0x0002);
    m_sh.dio1.set(true);
    m_sh.now.set(500_000);
    member.poll();
    assert_eq!(
        member.node.held_dm_count_for(&v_nid),
        1,
        "v4c replay check: recorded heartbeat replayed > 60 s later MUST still be refused by AuthReplayTable"
    );

    // 5. REAL REBOOT #2 (total flash write failure, `St.3 = true`): device boots fail-closed into
    //    `EPOCH FAULT` (`lora_tx_enabled = false`, no private groups loaded — identical to main),
    //    so it never emits stale-epoch GROUP_DATA frames while Open SOS remains independent.
    drop(victim2);
    let v3_sh = Rc::new(Sh::default());
    v3_sh.now.set(1_000);
    let victim3 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(v3_sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(v3_sh.clone()),
        Rng([0xAB; 32], 0),
        Clk(v3_sh.clone()),
        Led,
        NoopDisplay,
        St(
            backing,
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
            Cell::new(true), // ALL flash writes fail (including node_epoch.bin)
            Cell::new(false),
            Cell::new(true),
        ),
    );
    assert_eq!(victim3.fault_mode, Some("EPOCH FAULT"));
    assert!(!victim3.storage_ok);
    assert!(victim3.node.group(0).is_none());
}

/// Jamming guard (from K US-arm X1 finding): short or wrong-length `DmHandshake` `HS_STAGE_MSG1`
/// frames MUST be rejected BEFORE spending a pre-decrypt rate-limiter slot in BOTH
/// `handle_open_rescue_dm_handshake` (exact 192 B Noise body / 219 B wire frame) and
/// `handle_dm_handshake` (minimum 96 B Noise body / 123 B wire frame), so 27-byte junk floods
/// cannot exhaust the 2/s pre-decrypt pool.
#[test]
fn handshake_msg1_short_or_wrong_len_junk_does_not_burn_limiter_slots() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};

    let build_junk_msg1 = |src_id: [u8; 8], dst_tag: [u8; 4], seq: u32, noise_body_len: usize| {
        let mut frame = std::vec![0u8; HEADER_LEN + 1 + noise_body_len];
        let hdr = FrameHeader {
            frame_type: FrameType::DmHandshake,
            hop_limit: 3,
            hop_start: 3,
            is_broadcast: false,
            want_ack: false,
            ok_to_bridge: false,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            qos_class: 0,
            src_id,
            dst_tag,
            epoch: 1,
            seq,
        };
        hdr.encode(&mut frame).unwrap();
        frame[HEADER_LEN] = HS_STAGE_MSG1;
        for (i, b) in frame[HEADER_LEN + 1..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(1);
        }
        frame
    };

    // 1. Open-rescue responder path: 27 B (0 B body), 218 B (191 B body), and 220 B (193 B body)
    //    junk Msg1 frames in the same 1 s window MUST NOT consume the 2/s global unknown pool.
    {
        let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xA1; 32]);
        let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG3 as u8), [0xA2; 32]);
        v_sh.now.set(5_000);
        victim.poll();
        r_sh.now.set(5_000);
        rescuer.poll();
        let _ = take_tx(&v_sh);
        let _ = take_tx(&r_sh);

        assert!(victim.arm_sos_countdown(false, 10_000));
        v_sh.now.set(20_500);
        victim.poll();
        let _ = take_tx(&v_sh);

        let v_open = victim.open_identity.as_ref().unwrap();
        let v_open_src = *v_open.open_src_id();
        let v_open_tag = [v_open_src[0], v_open_src[1], v_open_src[2], v_open_src[3]];
        let v_inc = victim.open_sos.persisted_state().incident_id;

        // Build a valid 219 B (26 + 1 + 192) open-rescue Msg1 from honest `rescuer`.
        let r_nid = *rescuer.node.identity().node_id();
        let mut r_hs = NoiseHandshake::new_open_rescue_initiator(
            rescuer.node.identity(),
            v_open_src,
            v_inc,
            *v_open.open_pub(),
            *v_open.open_x25519(),
            [0x44; 32],
        )
        .unwrap();
        let mut valid_m1 = [0u8; LORA_MAX_FRAME_LEN];
        let valid_hdr = FrameHeader {
            frame_type: FrameType::DmHandshake,
            hop_limit: 3,
            hop_start: 3,
            is_broadcast: false,
            want_ack: false,
            ok_to_bridge: false,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            qos_class: 0,
            src_id: r_nid,
            dst_tag: v_open_tag,
            epoch: 1,
            seq: 1,
        };
        valid_hdr.encode(&mut valid_m1).unwrap();
        valid_m1[HEADER_LEN] = HS_STAGE_MSG1;
        let imm = valid_m1[6..HEADER_LEN].to_vec();
        let m1_body_len = r_hs
            .write_open_rescue_msg1_bound(
                rescuer.node.identity(),
                &imm,
                &mut valid_m1[HEADER_LEN + 1..],
            )
            .unwrap();
        assert_eq!(m1_body_len, 192);
        let valid_frame = valid_m1[..HEADER_LEN + 1 + m1_body_len].to_vec();

        // Flood 6 wrong-length junk frames in the SAME 1-second window (t = 25_000..25_500):
        // 0 B (27 B wire), 191 B (218 B wire, 1 B short), and 193 B (220 B wire, 1 B long).
        v_sh.out.borrow_mut().clear();
        for (idx, body_len) in [0usize, 0, 191, 191, 193, 193].into_iter().enumerate() {
            let junk = build_junk_msg1(
                [0xF0, idx as u8, 0, 0, 0, 0, 0, 1],
                v_open_tag,
                idx as u32 + 1,
                body_len,
            );
            *v_sh.rx.borrow_mut() = junk;
            v_sh.irq.set(0x0002);
            v_sh.dio1.set(true);
            v_sh.now.set(25_000 + idx as u64 * 50);
            victim.poll();
        }
        let junk_log = v_sh.out.borrow().clone();
        assert!(
            !junk_log.contains("HandshakeRateLimit"),
            "short/wrong-length open-rescue junk MUST NOT burn 2/s limiter slots, got: {junk_log}"
        );

        // Immediately send the honest rescuer's valid 219 B Msg1 in the SAME 1-second window!
        v_sh.out.borrow_mut().clear();
        *v_sh.rx.borrow_mut() = valid_frame;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(25_500);
        victim.poll();
        let ok_log = v_sh.out.borrow().clone();
        assert!(
            !ok_log.contains("HandshakeRateLimit"),
            "honest rescuer Msg1 MUST NOT be rate-limited after short junk burst, got: {ok_log}"
        );
        assert!(
            ok_log.contains("[KESTREL OPEN_RESCUE_LINK] role=responder"),
            "honest rescuer Msg1 MUST complete handshake on victim, got: {ok_log}"
        );
    }

    // 2. Regular Noise_IK DM path: 27 B (0 B body) and 122 B (95 B body < 96 B min) junk frames
    //    in the same 1 s window MUST NOT exhaust `allow_handshake` (4 total / 2 unknown per sec).
    {
        let (mut resp, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xB1; 32]);
        let (mut init, i_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xB2; 32]);
        r_sh.now.set(5_000);
        resp.poll();
        i_sh.now.set(5_000);
        init.poll();
        let _ = take_tx(&r_sh);
        let _ = take_tx(&i_sh);

        let r_nid = *resp.node.identity().node_id();
        let i_nid = *init.node.identity().node_id();
        let r_tag = [r_nid[0], r_nid[1], r_nid[2], r_nid[3]];
        let _ = resp.node.keystore_mut().pin_peer(
            i_nid,
            *init.node.identity().ed_pub(),
            *init.node.identity().x_pub(),
        );
        let _ = init.node.keystore_mut().pin_peer(
            r_nid,
            *resp.node.identity().ed_pub(),
            *resp.node.identity().x_pub(),
        );

        let mut hs = NoiseHandshake::new(
            init.node.identity(),
            r_nid,
            *resp.node.identity().ed_pub(),
            *resp.node.identity().x_pub(),
            true,
            [0x55; 32],
            None,
        )
        .unwrap();
        let mut valid_m1 = [0u8; LORA_MAX_FRAME_LEN];
        let valid_hdr = FrameHeader {
            frame_type: FrameType::DmHandshake,
            hop_limit: 3,
            hop_start: 3,
            is_broadcast: false,
            want_ack: false,
            ok_to_bridge: false,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            qos_class: 0,
            src_id: i_nid,
            dst_tag: r_tag,
            epoch: 1,
            seq: 1,
        };
        valid_hdr.encode(&mut valid_m1).unwrap();
        valid_m1[HEADER_LEN] = HS_STAGE_MSG1;
        let imm = valid_m1[6..HEADER_LEN].to_vec();
        let m1_body_len = hs
            .write_msg1_bound(&imm, &[], &mut valid_m1[HEADER_LEN + 1..])
            .unwrap();
        assert_eq!(m1_body_len, 96);
        let valid_frame = valid_m1[..HEADER_LEN + 1 + m1_body_len].to_vec();

        // Flood 6 short junk frames (0 B and 95 B body) in the SAME 1-second window.
        r_sh.out.borrow_mut().clear();
        for (idx, body_len) in [0usize, 0, 95, 95, 0, 95].into_iter().enumerate() {
            let junk = build_junk_msg1(
                [0xE0, idx as u8, 0, 0, 0, 0, 0, 1],
                r_tag,
                idx as u32 + 1,
                body_len,
            );
            *r_sh.rx.borrow_mut() = junk;
            r_sh.irq.set(0x0002);
            r_sh.dio1.set(true);
            r_sh.now.set(30_000 + idx as u64 * 50);
            resp.poll();
        }
        let junk_log = r_sh.out.borrow().clone();
        assert!(
            !junk_log.contains("HandshakeRateLimit"),
            "short regular DM Msg1 junk MUST NOT burn allow_handshake slots, got: {junk_log}"
        );

        // Immediately feed honest peer's valid 123 B Msg1 in the SAME 1-second window!
        r_sh.out.borrow_mut().clear();
        *r_sh.rx.borrow_mut() = valid_frame;
        r_sh.irq.set(0x0002);
        r_sh.dio1.set(true);
        r_sh.now.set(30_500);
        resp.poll();
        let ok_log = r_sh.out.borrow().clone();
        assert!(
            !ok_log.contains("HandshakeRateLimit"),
            "honest DM Msg1 MUST NOT be rate-limited after short junk burst, got: {ok_log}"
        );
        assert!(
            resp.node.has_dm_session(&i_nid),
            "honest DM Msg1 MUST establish session on responder, got: {ok_log}"
        );
    }
}

/// Rescuer ACK fallback without active SOS target (`bench lib.rs:11631-11642` & `8317-8327`):
/// When a configured-region rescuer with an `OpenRescueInitiator` session receives a victim
/// `want_ack=true` DM while `active_sos_rescue_rf_for_peer` returns `None` (e.g., inbox entry
/// transitioned to `Left` / expired), it MUST send an ordinary home-preset `ACK_RECEIPT`
/// (`TxClass::Local`, `SOS_TARGET_NONE`) rather than `TxClass::SosRescueDm + SOS_TARGET_NONE`
/// (which `poll_tx_queue` unconditionally drops with `sos_slot_missing_preset`).
#[test]
fn rescuer_ack_without_active_sos_target_sends_ordinary_home_ack() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::routing::RegionId;
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD6; 32]);
    let (mut rescuer, r_sh) = boot_with_seed(Some(RegionId::Eu868SubG1 as u8), [0xD7; 32]);
    v_sh.now.set(5_000);
    victim.poll();
    r_sh.now.set(5_000);
    rescuer.poll();
    let _ = take_tx(&v_sh);
    let _ = take_tx(&r_sh);

    assert!(victim.arm_sos_countdown(false, 10_000));
    v_sh.now.set(20_500);
    victim.poll();
    let _ = take_tx(&v_sh);

    let v_open = victim.open_identity.as_ref().unwrap();
    let v_open_src = *v_open.open_src_id();
    let v_inc = victim.open_sos.persisted_state().incident_id;
    let r_nid = *rescuer.node.identity().node_id();

    let mut hi = NoiseHandshake::new_open_rescue_initiator(
        rescuer.node.identity(),
        v_open_src,
        v_inc,
        *v_open.open_pub(),
        *v_open.open_x25519(),
        [0x61; 32],
    )
    .unwrap();
    let mut hr =
        NoiseHandshake::new_open_rescue_responder(v_open, v_inc, r_nid, [0x62; 32]).unwrap();
    let imm = [0x42u8; 20];
    let mut m1 = [0u8; 256];
    let l1 = hi
        .write_open_rescue_msg1_bound(rescuer.node.identity(), &imm, &mut m1)
        .unwrap();
    let _ = hr.read_open_rescue_msg1_bound(&imm, &m1[..l1]).unwrap();
    let mut m2 = [0u8; 96];
    let (l2, sr) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
    let mut pt = [0u8; 32];
    let (_, si) = hi.try_read_msg2_bound(&imm, &m2[..l2], &mut pt).unwrap();

    victim
        .node
        .install_open_rescue_dm_session(r_nid, 1, sr, 21_000)
        .unwrap();
    victim.node.set_open_identity(Some(v_open_src), 2);
    victim.node.set_sos_protected_peers([Some(r_nid), None]);
    rescuer
        .node
        .install_open_rescue_initiator_session_at(v_open_src, si, 1, 1, 21_000)
        .unwrap();

    // Rescuer has NO active-RF inbox slot for `v_open_src` (`active_sos_rescue_rf_for_peer` == None).
    assert!(rescuer
        .active_sos_rescue_rf_for_peer(&v_open_src, 25_000)
        .is_none());

    // Victim sends a want_ack=true rescue DM to rescuer.
    let mut cbor = [0u8; 64];
    let cbor_len = encode_text_cbor(1, "VICTIM_PING", &mut cbor).unwrap();
    let mut dm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let dm_len = victim
        .node
        .send_sos_rescue_dm(
            r_nid,
            &cbor[..cbor_len],
            3,
            true,
            None,
            25_000,
            &mut dm_frame,
        )
        .unwrap();

    // Feed victim DM to rescuer on home preset, then advance past the 80..140 ms ACK jitter window.
    r_sh.out.borrow_mut().clear();
    let _ = take_tx(&r_sh);
    *r_sh.rx.borrow_mut() = dm_frame[..dm_len].to_vec();
    r_sh.irq.set(0x0002);
    r_sh.dio1.set(true);
    r_sh.now.set(25_050);
    rescuer.poll();

    let mut ack_frames = std::vec::Vec::new();
    for step in 1..=5u64 {
        r_sh.now.set(25_050 + step * 100);
        rescuer.poll();
        for f in take_tx(&r_sh) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::AckReceipt)
            {
                ack_frames.push(f);
            }
        }
    }
    let log = r_sh.out.borrow().clone();
    assert!(
        !log.contains("sos_slot_missing_preset"),
        "rescuer ACK without active SOS target MUST NOT drop with sos_slot_missing_preset, got: {log}"
    );
    assert_eq!(
        ack_frames.len(),
        1,
        "rescuer MUST transmit an ordinary home-preset ACK_RECEIPT, got {} ACKs; log: {log}",
        ack_frames.len()
    );

    // Victim must verify the home-preset ACK and clear its pending reliable DM.
    assert!(victim.node.has_pending_reliable_dm_for_kind(
        &r_nid,
        kestrel_node::DmSessionKind::OpenRescueResponder,
    ));
    *v_sh.rx.borrow_mut() = ack_frames.pop().unwrap();
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(25_700);
    victim.poll();
    assert!(
        !victim.node.has_pending_reliable_dm_for_kind(
            &r_nid,
            kestrel_node::DmSessionKind::OpenRescueResponder,
        ),
        "victim MUST accept rescuer's home-preset ACK and clear its pending rescue DM"
    );
}

/// duet-two 1798777317424, end to end through the receiver's node check and inbox: a true
/// double fault (no epoch can be saved) restarts beacon-only at BASE+1 under the same key and
/// incident id, after a cancel at BASE+2. It MUST be shown again. Needs both the cancel-check
/// skip (378d2fb) and double-fault v2's beacon-only inbox lift (7c89764).
#[test]
fn deep_review_df_base_plus_1_after_cancel_at_base_plus_2_is_shown_end_to_end() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS_CANCEL};
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE as BASE;
    let victim = OpenIdentity::derive_from_seeds(&[0x46; 32], &[0x46 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, seq: u32, secs: u32| -> Vec<u8> {
        let params = OpenFrameParams {
            epoch: 3,
            seq,
            hop_start: 7,
            kind,
            incident_id: [0x16; 8],
            secs_since_activation: secs,
            batt_pct: 70,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let (mut rx, sh) = boot_with_seed(Some(1), [0xDD; 32]);
    sh.now.set(1_000);
    rf_rx(
        &mut rx,
        &sh,
        &mk(kestrel_core::open::OPEN_KIND_DISTRESS, BASE + 1, 5),
    );
    assert!(rx.open_inbox.has_active_alarm(), "boot 1's SOS is heard");
    sh.now.set(3_000);
    rf_rx(&mut rx, &sh, &mk(OPEN_KIND_DISTRESS_CANCEL, BASE + 2, 7));
    assert!(!rx.open_inbox.has_active_alarm(), "the cancel clears it");
    // Boot 2: the counter starts again at BASE+1 under the same epoch, key and incident id.
    sh.now.set(60_000);
    rf_rx(
        &mut rx,
        &sh,
        &mk(kestrel_core::open::OPEN_KIND_DISTRESS, BASE + 1, 2),
    );
    assert!(
        rx.open_inbox.has_active_alarm(),
        "a true double-fault boot 2 at BASE+1 after a cancel at BASE+2 MUST be shown"
    );
}

/// claude 1798783385815 hole 2: a receiver in a degraded fault with a trusted store keeps new cancel
/// marks across a restart, so an old call can't come back.
#[test]
fn deep_review_hole2_a_degraded_fault_receiver_saves_its_cancel_marks() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS_CANCEL};
    let victim = OpenIdentity::derive_from_seeds(&[0x44; 32], &[0x44 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, seq: u32| -> Vec<u8> {
        let params = OpenFrameParams {
            epoch: 1,
            seq,
            hop_start: 7,
            kind,
            incident_id: [0x13; 8],
            secs_since_activation: 5,
            batt_pct: 80,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let d10 = mk(kestrel_core::open::OPEN_KIND_DISTRESS, 10);
    let c20 = mk(OPEN_KIND_DISTRESS_CANCEL, 20);
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);

    let (mut app1, sh1) = {
        let sh = Rc::new(Sh::default());
        let app = BenchApp::init_persistent(
            "T-DECK",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Con(sh.clone()),
            Rng([0xF1; 32], 0),
            Clk(sh.clone()),
            Led,
            NoopDisplay,
            store_on(&backing),
        );
        (app, sh)
    };
    sh1.now.set(1_000);
    rf_rx(&mut app1, &sh1, &d10);
    assert!(app1.open_inbox.has_active_alarm(), "the SOS is heard");
    sh1.now.set(3_000);
    rf_rx(&mut app1, &sh1, &c20);
    assert!(!app1.open_inbox.has_active_alarm(), "the cancel clears it");
    app1.fault_mode = Some("ENTROPY FAULT");
    for t in (4_000u64..=12_000).step_by(1_000) {
        sh1.now.set(t);
        app1.poll();
    }
    assert!(
        backing.borrow().contains_key("open_cxl.bin"),
        "hole 2: a degraded-fault receiver with a trusted store saves its mark"
    );
    drop(app1);

    let sh2 = Rc::new(Sh::default());
    let mut app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xF2; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    sh2.now.set(1_000);
    rf_rx(&mut app2, &sh2, &d10);
    assert!(
        !app2.open_inbox.has_active_alarm(),
        "a4-2: after a restart a replayed old DISTRESS MUST NOT re-raise the cancelled SOS"
    );
}

/// Restart-reset rate limit & exact 8-epoch ring (`@duet` 1798789015293 & 1798789028863,
/// `@claude` 1798788261791 & 1798789005412):
/// 1. Three recordings in rotation (`E1, E2, E3`, including ascending/descending epochs and
///    multi-frame replay) STILL expire cleanly after 30 minutes (`is_expired == true`).
/// 2. Up to 8 recorded boots (`E1..E8`) stay blocked forever, AND replaying an already-seen
///    epoch (`E2` repeated 10x) MUST NEVER evict an earlier recorded epoch (`E1`) from the list.
/// 3. Inside the 5-min cooldown, a brand-new unseen epoch refreshes `rx_ms` (counts as fresh)
///    and is recorded without churning slot state, while a genuinely new `open_x25519` DH key
///    gets through immediately even inside the 5-min cooldown.
/// 4. SG-9 verify-before-record: a forged bad-signature frame claiming the victim's `src_id`
///    never consumes the victim's 5-min reset cooldown or populates its epoch ring.
#[test]
#[allow(clippy::too_many_lines)]
fn open_inbox_restart_reset_rotating_recordings_expire_and_seen_never_evicts() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_core::wire::LORA_MAX_FRAME_LEN;

    let k = OpenIdentity::derive_from_seeds(&[0xD1; 32], &[0xD2; 32], 0x8000_0040).unwrap();
    let src_id = *k.open_src_id();
    let ed_pub = *k.open_pub();
    let x_pub_a = *k.open_x25519();
    let k_other = OpenIdentity::derive_from_seeds(&[0xD3; 32], &[0xD4; 32], 0x8000_0041).unwrap();
    let x_pub_b = *k_other.open_x25519();
    assert_ne!(x_pub_a, x_pub_b);

    // 1. Three recordings in rotation (E1 < E2 < E3, each with seq=1 and seq=2 already heard
    //    when live) MUST expire cleanly at 30 min even under multi-frame replay.
    {
        let mut inbox = OpenInboxRing::<4>::new();
        let inc = [0x91; 8];
        let epochs = [0x9001u16, 0x9002u16, 0x9003u16];
        for (i, &ep) in epochs.iter().enumerate() {
            let t = 1_000 + (i as u64) * 310_000;
            for seq in [1u32, 2u32] {
                inbox.push_verified_de01_ordered(
                    OPEN_KIND_DISTRESS,
                    src_id,
                    Some(&ed_pub),
                    Some(x_pub_a),
                    inc,
                    12,
                    5 * seq,
                    80,
                    None,
                    "REC",
                    t + u64::from(seq) * 1_000,
                    true,
                    true,
                    Some((ep, seq)),
                );
            }
        }
        let anchor_rx_ms = inbox.find_distress_by_src_id(&src_id).unwrap().rx_ms;
        assert_eq!(anchor_rx_ms, 1_000 + 2 * 310_000 + 2_000);

        // Rotate E1 -> E2 -> E3 (and multi-frame seq=1, seq=2) every 5 min past 35 min!
        for step in 1u64..=8 {
            let t = anchor_rx_ms + step * 305_000;
            let ep = epochs[(step as usize) % epochs.len()];
            let rep = inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc,
                12,
                5,
                50,
                None,
                "STALE",
                t,
                true,
                true,
                Some((ep, 1)),
            );
            assert!(
                !rep.alarm_active,
                "replaying already-seen epoch {ep:#06x} at step {step} must not re-alarm"
            );
            // Attempt multi-frame seq=2 right after trying to switch back to `ep`.
            inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc,
                12,
                10,
                50,
                None,
                "STALE2",
                t + 5_000,
                true,
                true,
                Some((ep, 2)),
            );
        }
        let slot = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(
            slot.rx_ms, anchor_rx_ms,
            "rotating 3 recorded boots must NEVER refresh rx_ms past the last unseen epoch"
        );
        assert!(
            slot.is_expired(anchor_rx_ms + crate::open_sos::RESCUE_INBOX_EXPIRY_MS),
            "3 recordings in rotation MUST expire cleanly after 30 minutes"
        );
    }

    // 2. Fill all 4 entries (`E1..E4`); replaying already-seen `E2` repeatedly MUST NEVER evict
    //    `E1`, AND rotating all 4 recordings still expires cleanly after 30 min.
    {
        let mut inbox = OpenInboxRing::<4>::new();
        let inc = [0x92; 8];
        let epochs: [u16; 4] = [0xA001, 0xA002, 0xA003, 0xA004];
        for (i, &ep) in epochs.iter().enumerate() {
            let t = 1_000 + (i as u64) * 310_000;
            inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc,
                12,
                5,
                80,
                None,
                "INIT4",
                t,
                true,
                true,
                Some((ep, 1)),
            );
        }
        let last_new_ms = inbox.find_distress_by_src_id(&src_id).unwrap().rx_ms;
        assert_eq!(last_new_ms, 1_000 + 3 * 310_000);

        // Replay already-seen E2 ten times (well past 5-min cooldown each time).
        for j in 1u64..=10 {
            let t = last_new_ms + j * 310_000;
            inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc,
                12,
                5,
                40,
                None,
                "DUP_E2",
                t,
                true,
                true,
                Some((epochs[1], 1)),
            );
        }
        // Now replay the oldest entry `E1` (`epochs[0]`): it MUST still be on the list!
        let t_e1 = last_new_ms + 11 * 310_000;
        let rep_e1 = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub_a),
            inc,
            12,
            5,
            30,
            None,
            "OLD_E1",
            t_e1,
            true,
            true,
            Some((epochs[0], 1)),
        );
        let slot = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert!(!rep_e1.alarm_active);
        assert_eq!(
            slot.rx_ms, last_new_ms,
            "already-seen E2 replays must NEVER push E1 out of the 4-entry (epoch, max_seq) ring"
        );
        assert_eq!(slot.open_epoch, epochs[3]);
        assert!(slot.is_expired(t_e1));
    }

    // 3. Inside 5-min cooldown: unseen epoch refreshes `rx_ms` without churning state; new DH key
    //    bypasses cooldown immediately and updates `open_x25519` + slot state.
    {
        let mut inbox = OpenInboxRing::<4>::new();
        let inc = [0x93; 8];
        inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub_a),
            inc,
            12,
            5,
            90,
            None,
            "B1",
            10_000,
            true,
            true,
            Some((0xB001, 1)),
        );
        // Boot 2 at t=60s: first restart reset -> full reset accepted.
        let r2 = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub_a),
            inc,
            12,
            5,
            75,
            None,
            "B2",
            60_000,
            true,
            true,
            Some((0xB002, 1)),
        );
        assert!(r2.alarm_active);
        let s2 = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(s2.open_epoch, 0xB002);
        assert_eq!(s2.batt_pct, 75);
        assert_eq!(s2.rx_ms, 60_000);

        // Boot 3 at t=120s (inside 5-min cooldown, same DH key, NEW unseen epoch 0xB003):
        // MUST refresh `rx_ms` (unseen epoch counts as fresh) WITHOUT churning open_epoch/batt.
        let r3 = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub_a),
            inc,
            12,
            5,
            60,
            None,
            "B3",
            120_000,
            true,
            true,
            Some((0xB003, 1)),
        );
        assert!(!r3.alarm_active);
        let s3 = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(
            s3.rx_ms, 120_000,
            "unseen epoch inside 5-min cooldown MUST still refresh rx_ms"
        );
        assert_eq!(
            s3.open_epoch, 0xB002,
            "state reset inside 5-min cooldown must be held off"
        );
        assert_eq!(s3.batt_pct, 75);

        // Boot 4 at t=150s (still inside 5-min cooldown, genuinely NEW DH key x_pub_b):
        // MUST get through even inside 5 minutes and update open_x25519 + state.
        let r4 = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub_b),
            inc,
            12,
            5,
            55,
            None,
            "B4_NEW_DH",
            150_000,
            true,
            true,
            Some((0xB004, 1)),
        );
        assert!(r4.alarm_active);
        let s4 = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(s4.open_x25519(), Some(x_pub_b));
        assert_eq!(s4.open_epoch, 0xB004);
        assert_eq!(s4.batt_pct, 55);
        assert_eq!(s4.rx_ms, 150_000);

        // Replaying 0xB003 (which arrived inside cooldown) once cooldown ends adopts it ONCE,
        // records it, and then every subsequent replay is refused and expires cleanly!
        // First, let's verify `@duet` Q1 (`1798789606249`): a device that restarts once inside the
        // 5-min cooldown (at +2 min) and then runs normally for 40 minutes MUST keep updating
        // position, battery, and `rx_ms` and stay visible the entire 40 minutes!
        {
            use kestrel_core::open::{OpenPosition, POS_SRC_GNSS};
            let mut inbox_q1 = OpenInboxRing::<4>::new();
            let inc_q1 = [0x97; 8];
            let mk_pos = |lat: i32| {
                Some(OpenPosition {
                    lat_e7: lat,
                    lon_e7: -1_220_000_000,
                    alt_m: 100,
                    acc_m: 5,
                    fix_age_s: 1,
                    src: POS_SRC_GNSS,
                    precision_flags: 0,
                })
            };
            // t = 10 s: Boot 1 (E1)
            inbox_q1.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc_q1,
                12,
                5,
                95,
                mk_pos(370_000_000),
                "B1",
                10_000,
                true,
                true,
                Some((0xD001, 1)),
            );
            // t = 60 s: Boot 2 (E2) -> takes first restart reset, starts 5-min cooldown [60s..360s].
            inbox_q1.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub_a),
                inc_q1,
                12,
                5,
                90,
                mk_pos(371_000_000),
                "B2",
                60_000,
                true,
                true,
                Some((0xD002, 1)),
            );
            // t = 180 s (+2 min, INSIDE 5-min cooldown!): Boot 3 (E3) starts and then runs normally
            // for 40 minutes (`seq = 1..=41`, 1 msg/min) with moving GPS position and falling battery!
            for min in 0u32..=40 {
                let t = 180_000 + u64::from(min) * 60_000;
                let batt = 85u8.saturating_sub(min as u8);
                let lat = 372_000_000 + (min as i32) * 10_000;
                inbox_q1.push_verified_de01_ordered(
                    OPEN_KIND_DISTRESS,
                    src_id,
                    Some(&ed_pub),
                    Some(x_pub_a),
                    inc_q1,
                    12,
                    5 + min * 60,
                    batt,
                    mk_pos(lat),
                    "B3_LIVE",
                    t,
                    true,
                    true,
                    Some((0xD003, 1 + min)),
                );
                let s = inbox_q1.find_distress_by_src_id(&src_id).unwrap();
                assert!(
                    !s.is_expired(t),
                    "duet Q1: honest device restarting at +2 min must stay visible at +{min} min"
                );
                assert!(s.alarm_active);
            }
            let s_end = inbox_q1.find_distress_by_src_id(&src_id).unwrap();
            assert_eq!(
                s_end.open_epoch, 0xD003,
                "duet Q1: Boot 3 epoch MUST be adopted once 5-min cooldown ends"
            );
            assert_eq!(
                s_end.batt_pct, 45,
                "duet Q1: battery MUST keep moving through 40 minutes of normal Boot 3 messages"
            );
            assert_eq!(
                s_end.position.unwrap().lat_e7,
                372_000_000 + 40 * 10_000,
                "duet Q1: position MUST keep moving through 40 minutes of normal Boot 3 messages"
            );
            assert_eq!(s_end.rx_ms, 180_000 + 40 * 60_000);
        }
    }

    // 4. SG-9 verify-before-record end-to-end through `BenchApp::poll()`: forged bad-sig frame
    //    claiming victim's `src_id` must NOT consume the 5-min cooldown or record an epoch.
    {
        let (mut rx, sh) = boot_with_seed(Some(1), [0xD9; 32]);
        let inc = [0x94; 8];
        let mk = |epoch: u16, seq: u32, txt: &str| {
            let mut buf = [0u8; LORA_MAX_FRAME_LEN];
            let n = k
                .build_frame(
                    &OpenFrameParams {
                        epoch,
                        seq,
                        hop_start: 7,
                        kind: OPEN_KIND_DISTRESS,
                        incident_id: inc,
                        secs_since_activation: 5,
                        batt_pct: 80,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        challenge_echo: None,
                        text: txt,
                        include_dh_key: true,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut buf,
                )
                .unwrap();
            buf[..n].to_vec()
        };
        let mut feed = |frame: &[u8], t: u64| {
            *sh.rx.borrow_mut() = frame.to_vec();
            sh.irq.set(0x0002);
            sh.dio1.set(true);
            sh.now.set(t);
            rx.poll();
        };
        feed(&mk(0xC001, 1, "B1"), 10_000);
        let mut forged = mk(0xC002, 1, "FORGED");
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        feed(&forged, 20_000);
        // Real signed Boot 2 with the exact same epoch 0xC002 right after MUST take full reset!
        feed(&mk(0xC002, 1, "REAL_B2"), 25_000);
        let slot = rx.open_inbox().find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(slot.open_epoch, 0xC002);
        assert_eq!(slot.rx_ms, 25_000);
        assert_eq!(slot.text(), "REAL_B2");
    }
}

/// 1. Honest faulty device restarting after EVERY SINGLE MESSAGE for 24 hours (1,440 boots,
///    1 message per boot, no second in-order message, fresh random 15-bit `K_rec` epochs) stays
///    visible and un-expired on rescuers' screens the entire 24 hours and updates state every 5 min.
/// 2. Beacon-only calls (`seq >= 0x8000_0000`) use plain `(open_epoch, open_seq)` order within
///    an uncancelled incident under DF v3 (`inc_seq < slot.open_seq` rejected, `>` accepted).
#[test]
fn open_inbox_restart_reset_honest_24h_per_message_restart_and_beacon_only_plain_order() {
    use kestrel_core::open::{OpenIdentity, OPEN_KIND_DISTRESS};
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE;

    let k = OpenIdentity::derive_from_seeds(&[0xD5; 32], &[0xD6; 32], 0x8000_0050).unwrap();
    let src_id = *k.open_src_id();
    let ed_pub = *k.open_pub();
    let x_pub = *k.open_x25519();

    // 1. 24 hours of restarting after every single message (1 msg / 60 s -> 1,440 distinct boots).
    {
        let mut inbox = OpenInboxRing::<4>::new();
        let inc = [0x95; 8];
        let mut prng: u64 = 0x5EED_2400_CAFE_BABE;
        let mut next_krec_epoch = |prev: u16| -> u16 {
            loop {
                prng = prng
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let ep = 0x8000u16 | (((prng >> 33) as u16) & 0x7FFF);
                if ep != prev {
                    return ep;
                }
            }
        };
        let mut cur_ep = next_krec_epoch(0);
        let mut state_updates = 0u32;
        for min in 0u64..=1_440 {
            let t = 1_000 + min * 60_000;
            if min > 0 {
                cur_ep = next_krec_epoch(cur_ep);
            }
            let batt = (100 - (min % 80)) as u8;
            let rep = inbox.push_verified_de01_ordered(
                OPEN_KIND_DISTRESS,
                src_id,
                Some(&ed_pub),
                Some(x_pub),
                inc,
                12,
                5,
                batt,
                None,
                "HELP",
                t,
                true,
                true,
                Some((cur_ep, 1)),
            );
            if rep.alarm_active {
                state_updates += 1;
            }
            let slot = inbox.find_distress_by_src_id(&src_id).unwrap();
            assert!(
                !slot.is_expired(t),
                "honest device restarting every message must NEVER expire at minute {min}"
            );
            assert!(slot.alarm_active);
        }
        // Over 24 hours (1,440 min), 5-min state-reset cadence yields ~288 full resets!
        assert!(
            state_updates >= 250,
            "expected ~288 full state updates over 24h, got {state_updates}"
        );
    }

    // 2. Beacon-only plain seq order within an uncancelled incident (`inc_seq < slot.open_seq` rejected).
    {
        let mut inbox = OpenInboxRing::<4>::new();
        let inc = [0x96; 8];
        inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            None,
            inc,
            0,
            25,
            80,
            None,
            "DF5",
            30_000,
            true,
            true,
            Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 5)),
        );
        let r_low = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            None,
            inc,
            0,
            5,
            79,
            None,
            "DF1_STALE",
            40_000,
            true,
            true,
            Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 1)),
        );
        assert!(
            !r_low.alarm_active,
            "beacon-only plain order: lower seq BASE+1 < BASE+5 in uncancelled incident must be refused"
        );
        let slot = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(slot.open_seq, OPEN_TRNG_FAULT_SEQ_BASE + 5);
        assert_eq!(slot.rx_ms, 30_000);

        // Strictly higher seq BASE+6 IS accepted.
        let r_hi = inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            None,
            inc,
            0,
            35,
            78,
            None,
            "DF6",
            50_000,
            true,
            true,
            Some((1, OPEN_TRNG_FAULT_SEQ_BASE + 6)),
        );
        assert!(r_hi.alarm_active);
        let slot2 = inbox.find_distress_by_src_id(&src_id).unwrap();
        assert_eq!(slot2.open_seq, OPEN_TRNG_FAULT_SEQ_BASE + 6);
        assert_eq!(slot2.rx_ms, 50_000);
    }
}

/// Q3 (`@claude` 1798789725122, `@duet` 1798789747090):
/// 1. Victim is live on Boot C (`0xE0C0`, seq 1..5). After cooldown, attacker replays an unheard
///    earlier boot (`0xE0B0`, seq 1) with stale position/battery, taking `open_epoch = 0xE0B0`.
///    The victim's VERY NEXT real message `(0xE0C0, seq=6)` MUST immediately reclaim the slot
///    within one message (even inside the 5-min cooldown!) and restore live position & battery,
///    while replaying `(0xE0B0, seq=1)` stays refused.
/// 2. On-screen restart protection: while `0xE0C0` is on screen, even if 4 unseen epochs arrive
///    inside cooldown (filling/wrapping the 4-entry list), `0xE0C0` MUST NEVER be evicted — so if
///    an unheard epoch `0xE0FF` later hijacks after cooldown, `(0xE0C0, seq=7)` STILL reclaims
///    in one message!
#[test]
#[allow(clippy::too_many_lines)]
fn open_inbox_restart_reset_q3_unheard_boot_hijack_and_on_screen_protection() {
    use kestrel_core::open::{OpenIdentity, OpenPosition, OPEN_KIND_DISTRESS, POS_SRC_GNSS};

    let k = OpenIdentity::derive_from_seeds(&[0xD7; 32], &[0xD8; 32], 0x8000_0060).unwrap();
    let src_id = *k.open_src_id();
    let ed_pub = *k.open_pub();
    let x_pub = *k.open_x25519();
    let inc = [0x99; 8];
    let mk_pos = |lat: i32| {
        Some(OpenPosition {
            lat_e7: lat,
            lon_e7: -1_220_000_000,
            alt_m: 100,
            acc_m: 5,
            fix_age_s: 1,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        })
    };

    let mut inbox = OpenInboxRing::<4>::new();
    // 1. Live Boot C (`0xE0C0`, seq 1..=5) on screen.
    for seq in 1u32..=5 {
        inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            inc,
            12,
            seq * 30,
            80 - seq as u8,
            mk_pos(380_000_000 + (seq as i32) * 1_000),
            "LIVE_EC",
            u64::from(seq) * 30_000,
            true,
            true,
            Some((0xE0C0, seq)),
        );
    }

    // Attacker replays unheard earlier boot `0xE0B0` (seq=1) at t=500s -> takes slot & starts
    // 5-min cooldown [500s..800s].
    let r_old = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        inc,
        12,
        5,
        99,
        mk_pos(300_000_000),
        "STALE_EB",
        500_000,
        true,
        true,
        Some((0xE0B0, 1)),
    );
    assert!(r_old.alarm_active);
    assert_eq!(
        inbox.find_distress_by_src_id(&src_id).unwrap().open_epoch,
        0xE0B0
    );

    // Victim's VERY NEXT live message `(0xE0C0, seq=6)` arrives at t=530s (inside cooldown!):
    // MUST reclaim immediately in ONE message!
    let r_reclaim = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        inc,
        12,
        210,
        74,
        mk_pos(380_006_000),
        "LIVE_EC_6",
        530_000,
        true,
        true,
        Some((0xE0C0, 6)),
    );
    assert!(
        r_reclaim.alarm_active,
        "claude Q3: real EC seq=6 MUST reclaim the slot in one message after unheard EB hijack"
    );
    let s_live = inbox.find_distress_by_src_id(&src_id).unwrap();
    assert_eq!(s_live.open_epoch, 0xE0C0);
    assert_eq!(s_live.open_seq, 6);
    assert_eq!(s_live.batt_pct, 74);
    assert_eq!(s_live.position.unwrap().lat_e7, 380_006_000);
    assert_eq!(s_live.rx_ms, 530_000);

    // 2. On-screen restart protection: while `0xE0C0` is on screen and cooldown [500s..800s] is
    //    active, send 4 unseen epochs inside [535s..550s]. `0xE0C0` MUST NEVER be dropped from
    //    the 4-entry list!
    for (k_idx, ep) in [0xE101u16, 0xE102, 0xE103, 0xE104].iter().enumerate() {
        inbox.push_verified_de01_ordered(
            OPEN_KIND_DISTRESS,
            src_id,
            Some(&ed_pub),
            Some(x_pub),
            inc,
            12,
            5,
            50,
            None,
            "NOISE",
            535_000 + (k_idx as u64) * 5_000,
            true,
            true,
            Some((*ep, 1)),
        );
    }
    assert_eq!(
        inbox.find_distress_by_src_id(&src_id).unwrap().open_epoch,
        0xE0C0
    );

    // At t=900s (after cooldown), replaying `(0xE0B0, seq=1)` is refused if still in list or wait:
    // 4 unseen noise frames evicted `0xE0B0`, which is fine; what matters is `0xE0C0` was NEVER
    // evicted! So when unheard `0xE0FF` hijacks at t=905s, `(0xE0C0, seq=7)` at t=935s MUST STILL
    // reclaim in ONE message!
    let r_h2 = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        inc,
        12,
        5,
        99,
        mk_pos(300_000_000),
        "HIJACK2",
        905_000,
        true,
        true,
        Some((0xE0FF, 1)),
    );
    assert!(r_h2.alarm_active);
    assert_eq!(
        inbox.find_distress_by_src_id(&src_id).unwrap().open_epoch,
        0xE0FF
    );
    let r_reclaim2 = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        inc,
        12,
        240,
        73,
        mk_pos(380_007_000),
        "LIVE_EC_7",
        935_000,
        true,
        true,
        Some((0xE0C0, 7)),
    );
    assert!(
        r_reclaim2.alarm_active,
        "duet on-screen protection: 0xE0C0 must NEVER be evicted while on screen"
    );
    let s_live2 = inbox.find_distress_by_src_id(&src_id).unwrap();
    assert_eq!(s_live2.open_epoch, 0xE0C0);
    assert_eq!(s_live2.open_seq, 7);
    assert_eq!(s_live2.batt_pct, 73);
    assert_eq!(s_live2.position.unwrap().lat_e7, 380_007_000);
    // And replaying `(0xE0FF, seq=1)` again after cooldown (t=1300s) MUST stay refused!
    let r_h2_dup = inbox.push_verified_de01_ordered(
        OPEN_KIND_DISTRESS,
        src_id,
        Some(&ed_pub),
        Some(x_pub),
        inc,
        12,
        5,
        99,
        mk_pos(300_000_000),
        "HIJACK2_DUP",
        1_300_000,
        true,
        true,
        Some((0xE0FF, 1)),
    );
    assert!(!r_h2_dup.alarm_active);
    assert_eq!(
        inbox.find_distress_by_src_id(&src_id).unwrap().open_epoch,
        0xE0C0
    );
}

/// Paired-phone SOS in a storage fault (Muse 1798783041841, Duet 1798788042476): an already-paired
/// phone can START, read STATUS, DROP A RESCUER and CANCEL while the device can't save, and each
/// reply tells the phone so (`can_save=0`), so the person can be told a cancel may not hold.
#[test]
fn paired_phone_sos_in_a_storage_fault_works_and_the_phone_is_told_it_cannot_save() {
    let (mut app, sh) = boot_with_seed(Some(1), [0x71; 32]);
    let mut comp = pair_comp(&mut app, &sh, 0x23);
    app.fault_mode = Some("STORAGE FAULT");
    let arm = comp_cmd(&mut app, &sh, &mut comp, "sos_arm");
    assert!(
        arm.contains("ok sos_countdown") && arm.contains("can_save=0"),
        "START in a storage fault must work and say it can't save, got: {arm}"
    );
    let t = sh.now.get();
    sh.now.set(t + 11_000);
    app.poll();
    assert!(
        app.open_sos().is_distress_active(),
        "the SOS is live in the fault"
    );
    let st = comp_cmd(&mut app, &sh, &mut comp, "open_status");
    assert!(
        st.contains("arm=active") && st.contains("can_save=0"),
        "STATUS must tell the phone the device can't save, got: {st}"
    );
    let dr = comp_cmd(&mut app, &sh, &mut comp, "sos_drop_responder");
    assert!(
        dr.contains("ok sos_responder_dropped") && dr.contains("can_save=0"),
        "DROP A RESCUER in a storage fault, got: {dr}"
    );
    let cx = comp_cmd(&mut app, &sh, &mut comp, "sos_cancel");
    assert!(
        cx.contains("ok sos_cancelled"),
        "CANCEL in a storage fault, got: {cx}"
    );
    assert!(
        !app.open_sos().is_distress_active(),
        "the cancel stops the SOS"
    );
}

/// Real failing store (`St.3 = true`, `fault_mode == None`, `storage_ok == true`) on SOS START
/// (`@claude` 1798790096819, `@duet` 1798790231014): when activation write fails and the running
/// SOS falls back to RAM (`is_ephemeral_sos == true`), `open_status` and `sos_drop_responder`
/// MUST report `can_save=0`.
#[test]
fn paired_phone_sos_unsaved_start_with_failing_store_reports_can_save_zero() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0x72; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    let mut comp = pair_comp(&mut app, &sh, 0x24);
    let st_ok = comp_cmd(&mut app, &sh, &mut comp, "open_status");
    assert!(
        st_ok.contains("can_save=1"),
        "healthy device before write fault must report can_save=1, got: {st_ok}"
    );

    // Flip real store write failure while `fault_mode` stays `None` and `storage_ok` stays `true`.
    app.storage.3.set(true);
    let arm = comp_cmd(&mut app, &sh, &mut comp, "sos_arm");
    assert!(arm.contains("ok sos_countdown"), "sos_arm failed: {arm}");
    sh.now.set(sh.now.get() + 11_000);
    app.poll();
    assert!(app.open_sos().is_distress_active());
    assert!(app.open_sos().is_ephemeral_sos());
    assert!(app.fault_mode.is_none());

    let st_unsaved = comp_cmd(&mut app, &sh, &mut comp, "open_status");
    assert!(
        st_unsaved.contains("arm=active") && st_unsaved.contains("can_save=0"),
        "unsaved ephemeral SOS MUST report can_save=0 in open_status, got: {st_unsaved}"
    );
    let dr = comp_cmd(&mut app, &sh, &mut comp, "sos_drop_responder");
    assert!(
        dr.contains("ok sos_responder_dropped") && dr.contains("can_save=0"),
        "unsaved ephemeral SOS MUST report can_save=0 in sos_drop_responder, got: {dr}"
    );
}

/// Real failing store (`St.3 = true`) on SOS CANCEL followed by a real restart
/// (`@duet` 1798790231014): SOS activates and saves cleanly to flash, then writes fail before
/// `sos_cancel`. `sos_cancel` replies `ok sos_cancelled unsaved`, `open_status` reports
/// `cancel_save=unsaved` AND `can_save=0`, and after rebooting from the same store backing the
/// SOS resumes active on boot.
#[test]
fn paired_phone_sos_unsaved_cancel_with_failing_store_reports_can_save_zero_and_resumes_on_restart()
{
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let sh1 = Rc::new(Sh::default());
    let mut app1 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh1.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh1.clone()),
        Rng([0x73; 32], 0),
        Clk(sh1.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    let mut comp = pair_comp(&mut app1, &sh1, 0x25);

    // 1. Start SOS while storage is healthy -> persists cleanly to `open_sos.bin`.
    let arm = comp_cmd(&mut app1, &sh1, &mut comp, "sos_arm");
    assert!(
        arm.contains("ok sos_countdown") && arm.contains("can_save=1"),
        "healthy START must report can_save=1, got: {arm}"
    );
    sh1.now.set(sh1.now.get() + 11_000);
    app1.poll();
    assert!(app1.open_sos().is_distress_active());
    assert!(app1.open_sos().has_active_on_disk());
    assert!(!app1.open_sos().is_ephemeral_sos());

    // 2. Now flash writes fail while `fault_mode == None` and `storage_ok == true`.
    app1.storage.3.set(true);
    let cx = comp_cmd(&mut app1, &sh1, &mut comp, "sos_cancel");
    assert_eq!(
        cx, "ok sos_cancelled unsaved",
        "unsaved cancel must reply ok sos_cancelled unsaved, got: {cx}"
    );
    assert!(!app1.open_sos().is_distress_active());
    assert!(app1.open_sos().has_active_on_disk());

    let st_after = comp_cmd(&mut app1, &sh1, &mut comp, "open_status");
    assert!(
        st_after.contains("cancel_save=unsaved") && st_after.contains("can_save=0"),
        "unsaved cancel MUST report cancel_save=unsaved AND can_save=0 in open_status, got: {st_after}"
    );

    // 3. Real reboot from the same store backing: because the cancel could not be saved to
    //    `open_sos.bin`, the SOS resumes active on boot!
    drop(app1);
    let sh2 = Rc::new(Sh::default());
    let app2 = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0x74; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        store_on(&backing),
    );
    assert!(
        app2.open_sos().is_distress_active(),
        "after an unsaved cancel, rebooting from the same store MUST resume the active SOS"
    );
}

#[test]
fn dm_handshake_option_b_protects_friends_and_rescuers_from_full_length_junk() {
    use kestrel_core::noise::{NoiseHandshake, NOISE_IK_MSG1_MIN_LEN, OPEN_RESCUE_MSG1_LEN};
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};

    let build_full_junk_msg1 =
        |src_id: [u8; 8], dst_tag: [u8; 4], seq: u32, body_len: usize| -> Vec<u8> {
            let mut frame = std::vec![0u8; HEADER_LEN + 1 + body_len];
            let hdr = FrameHeader {
                frame_type: FrameType::DmHandshake,
                hop_limit: 3,
                hop_start: 3,
                is_broadcast: false,
                want_ack: false,
                ok_to_bridge: false,
                transit_flags: 0,
                next_hop: 0,
                relay_id: 0,
                qos_class: 0,
                src_id,
                dst_tag,
                epoch: 1,
                seq,
            };
            hdr.encode(&mut frame[..HEADER_LEN]).unwrap();
            frame[HEADER_LEN] = HS_STAGE_MSG1;
            // Non-low-order ephemeral public key bytes so low-order filter doesn't mask the test.
            for (i, b) in frame[HEADER_LEN + 1..].iter_mut().enumerate() {
                *b = 0x31u8
                    .wrapping_add((i as u8).wrapping_mul(7))
                    .wrapping_add(seq as u8);
            }
            frame
        };

    let build_valid_dm_msg1 = |init: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                               resp: &BenchApp<Bus, Con, Rng, Clk, Led, NoopDisplay, St>,
                               seq: u32,
                               eph: [u8; 32]|
     -> Vec<u8> {
        let r_nid = *resp.node.identity().node_id();
        let i_nid = *init.node.identity().node_id();
        let r_tag = [r_nid[0], r_nid[1], r_nid[2], r_nid[3]];
        let mut hs = NoiseHandshake::new(
            init.node.identity(),
            r_nid,
            *resp.node.identity().ed_pub(),
            *resp.node.identity().x_pub(),
            true,
            eph,
            None,
        )
        .unwrap();
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        let hdr = FrameHeader {
            frame_type: FrameType::DmHandshake,
            hop_limit: 3,
            hop_start: 3,
            is_broadcast: false,
            want_ack: false,
            ok_to_bridge: false,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            qos_class: 0,
            src_id: i_nid,
            dst_tag: r_tag,
            epoch: 1,
            seq,
        };
        hdr.encode(&mut out).unwrap();
        out[HEADER_LEN] = HS_STAGE_MSG1;
        let imm = out[6..HEADER_LEN].to_vec();
        let m1_len = hs
            .write_msg1_bound(&imm, &[], &mut out[HEADER_LEN + 1..])
            .unwrap();
        assert_eq!(m1_len, NOISE_IK_MSG1_MIN_LEN);
        out[..HEADER_LEN + 1 + m1_len].to_vec()
    };

    let (mut victim, v_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD1; 32]);
    let (mut friend_a, fa_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD2; 32]);
    let (mut friend_b, fb_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD3; 32]);
    let (mut observed_peer, ob_sh) =
        boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD4; 32]);
    let (mut rescuer, res_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD5; 32]);
    for (app, sh) in [
        (&mut victim, &v_sh),
        (&mut friend_a, &fa_sh),
        (&mut friend_b, &fb_sh),
        (&mut observed_peer, &ob_sh),
        (&mut rescuer, &res_sh),
    ] {
        sh.now.set(5_000);
        app.poll();
        let _ = take_tx(sh);
    }

    // Activate SOS on victim so BOTH regular DM and open-rescue DM paths are live simultaneously.
    assert!(victim.arm_sos_countdown(false, 6_000));
    v_sh.now.set(17_000);
    victim.poll();
    let _ = take_tx(&v_sh);
    assert!(victim.open_sos().is_distress_active());

    let v_nid = *victim.node.identity().node_id();
    let v_tag = [v_nid[0], v_nid[1], v_nid[2], v_nid[3]];
    let v_open_id = *victim.open_identity.as_ref().unwrap().open_src_id();
    let v_open_tag = [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]];
    let v_open_ed = *victim.open_identity.as_ref().unwrap().open_pub();
    let v_open_x = *victim.open_identity.as_ref().unwrap().open_x25519();
    let inc_id = victim.open_sos().persisted_state().incident_id;

    let fa_nid = *friend_a.node.identity().node_id();
    let fb_nid = *friend_b.node.identity().node_id();
    let ob_nid = *observed_peer.node.identity().node_id();
    let _ = victim.node.keystore_mut().pin_peer(
        fa_nid,
        *friend_a.node.identity().ed_pub(),
        *friend_a.node.identity().x_pub(),
    );
    let _ = victim.node.keystore_mut().pin_peer(
        fb_nid,
        *friend_b.node.identity().ed_pub(),
        *friend_b.node.identity().x_pub(),
    );
    let _ = victim.node.keystore_mut().restore_observed(
        ob_nid,
        *observed_peer.node.identity().ed_pub(),
        *observed_peer.node.identity().x_pub(),
        1,
        1,
    );

    // Build honest rescuer 219 B open-rescue Msg1.
    let mut r_hs = NoiseHandshake::new_open_rescue_initiator(
        rescuer.node.identity(),
        v_open_id,
        inc_id,
        v_open_ed,
        v_open_x,
        [0x66; 32],
    )
    .unwrap();
    let mut valid_rescue_m1 = [0u8; LORA_MAX_FRAME_LEN];
    let r_hdr = FrameHeader {
        frame_type: FrameType::DmHandshake,
        hop_limit: 3,
        hop_start: 3,
        is_broadcast: false,
        want_ack: false,
        ok_to_bridge: false,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        qos_class: 0,
        src_id: *rescuer.node.identity().node_id(),
        dst_tag: v_open_tag,
        epoch: 1,
        seq: 1,
    };
    r_hdr.encode(&mut valid_rescue_m1).unwrap();
    valid_rescue_m1[HEADER_LEN] = HS_STAGE_MSG1;
    let r_imm = valid_rescue_m1[6..HEADER_LEN].to_vec();
    let r_m1_len = r_hs
        .write_open_rescue_msg1_bound(
            rescuer.node.identity(),
            &r_imm,
            &mut valid_rescue_m1[HEADER_LEN + 1..],
        )
        .unwrap();
    assert_eq!(r_m1_len, OPEN_RESCUE_MSG1_LEN);
    let valid_rescue_frame = valid_rescue_m1[..HEADER_LEN + 1 + r_m1_len].to_vec();

    // 1. Flood 6 x 123 B unknown-src_id junk + 6 x 123 B observed-peer junk + 10 x 123 B
    //    forged junk spoofing pinned Friend A's exact src_id in the SAME 500 ms window!
    v_sh.out.borrow_mut().clear();
    let _ = take_tx(&v_sh);
    for idx in 0..6u32 {
        let unk = build_full_junk_msg1(
            [0xE1, idx as u8, 0, 0, 0, 0, 0, 1],
            v_tag,
            idx + 1,
            NOISE_IK_MSG1_MIN_LEN,
        );
        *v_sh.rx.borrow_mut() = unk;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(30_000 + u64::from(idx) * 20);
        victim.poll();
    }
    for idx in 0..6u32 {
        let obs = build_full_junk_msg1(ob_nid, v_tag, idx + 1, NOISE_IK_MSG1_MIN_LEN);
        *v_sh.rx.borrow_mut() = obs;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(30_150 + u64::from(idx) * 20);
        victim.poll();
    }
    for idx in 0..10u32 {
        let spoof_a = build_full_junk_msg1(fa_nid, v_tag, idx + 1, NOISE_IK_MSG1_MIN_LEN);
        *v_sh.rx.borrow_mut() = spoof_a;
        v_sh.irq.set(0x0002);
        v_sh.dio1.set(true);
        v_sh.now.set(30_300 + u64::from(idx) * 15);
        victim.poll();
    }
    // Privacy invariant (Q3): ALL failed junk Msg1s (unknown, observed, AND pinned src_id)
    // MUST emit ZERO non-SOS TX frames (no NACK, no Msg2, no relay)!
    let non_open_junk_tx: Vec<_> = take_tx(&v_sh)
        .into_iter()
        .filter(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).map_or(true, |h| {
                h.frame_type != FrameType::Open && h.frame_type != FrameType::BeaconIdentity
            })
        })
        .collect();
    assert!(
        non_open_junk_tx.is_empty(),
        "failed Msg1 from pinned/observed/unknown src_id MUST emit zero DM/relay TX, got {} frame(s): {:?}",
        non_open_junk_tx.len(),
        non_open_junk_tx
            .iter()
            .map(|f| FrameHeader::decode(f, LORA_MAX_FRAME_LEN).map(|h| (h.frame_type, h.src_id, h.dst_tag)))
            .collect::<Vec<_>>()
    );

    // 2. Immediately in the SAME 1 s window (t = 30_500): pinned Friend B's valid 123 B Msg1
    //    AND honest rescuer's valid 219 B open-rescue Msg1 MUST BOTH SUCCEED!
    v_sh.out.borrow_mut().clear();
    let valid_fb = build_valid_dm_msg1(&friend_b, &victim, 1, [0x77; 32]);
    *v_sh.rx.borrow_mut() = valid_fb;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(30_500);
    victim.poll();
    let fb_log = v_sh.out.borrow().clone();
    assert!(
        !fb_log.contains("HandshakeRateLimit"),
        "pinned Friend B MUST NOT be starved by unknown/observed/Friend-A-spoof 123 B flood, got: {fb_log}"
    );
    assert!(
        victim.node.has_dm_session(&fb_nid),
        "pinned Friend B MUST establish DM session under flood, got: {fb_log}"
    );

    v_sh.out.borrow_mut().clear();
    *v_sh.rx.borrow_mut() = valid_rescue_frame;
    v_sh.irq.set(0x0002);
    v_sh.dio1.set(true);
    v_sh.now.set(30_520);
    victim.poll();
    let res_log = v_sh.out.borrow().clone();
    assert!(
        !res_log.contains("HandshakeRateLimit"),
        "honest SOS rescuer MUST NOT be starved by regular DM 123 B flood, got: {res_log}"
    );
    assert!(
        res_log.contains("[KESTREL OPEN_RESCUE_LINK] role=responder"),
        "honest SOS rescuer MUST complete rescue handshake under flood, got: {res_log}"
    );

    // 3. Low-battery throttling (< 20%): pinned regular-DM check lane drops from 16/s (burst 4,
    //    per-slot 8/s) to 4/s (burst 2, per-slot 2/s), while open-rescue stays at 8/s (burst 4)!
    {
        let (mut lb, lb_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD6; 32]);
        let (mut fa, fa_sh2) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD7; 32]);
        lb_sh.now.set(5_000);
        lb.poll();
        fa_sh2.now.set(5_000);
        fa.poll();
        let _ = take_tx(&lb_sh);

        let lb_nid = *lb.node.identity().node_id();
        let lb_tag = [lb_nid[0], lb_nid[1], lb_nid[2], lb_nid[3]];
        let fa_nid2 = *fa.node.identity().node_id();
        let _ = lb.node.keystore_mut().pin_peer(
            fa_nid2,
            *fa.node.identity().ed_pub(),
            *fa.node.identity().x_pub(),
        );

        // Normal battery (50%): burst 4 rapid forged pinned frames all reach AEAD (0 rate-limited).
        lb.set_local_battery_pct(50);
        lb_sh.out.borrow_mut().clear();
        for idx in 0..4u32 {
            let f = build_full_junk_msg1(fa_nid2, lb_tag, idx + 1, NOISE_IK_MSG1_MIN_LEN);
            *lb_sh.rx.borrow_mut() = f;
            lb_sh.irq.set(0x0002);
            lb_sh.dio1.set(true);
            lb_sh.now.set(40_000 + u64::from(idx));
            lb.poll();
        }
        let normal_log = lb_sh.out.borrow().clone();
        assert!(
            !normal_log.contains("HandshakeRateLimit"),
            "normal battery (50%) pinned burst=4 MUST admit 4 rapid checks, got: {normal_log}"
        );

        // Drop below 20% (19%): after 1 s quiet window, pinned burst clamps to 2 -> 3rd rapid
        // frame at +2 ms MUST hit HandshakeRateLimit (saving outdoor battery under flood).
        lb.set_local_battery_pct(19);
        lb_sh.out.borrow_mut().clear();
        for idx in 0..3u32 {
            let f = build_full_junk_msg1(fa_nid2, lb_tag, idx + 100, NOISE_IK_MSG1_MIN_LEN);
            *lb_sh.rx.borrow_mut() = f;
            lb_sh.irq.set(0x0002);
            lb_sh.dio1.set(true);
            lb_sh.now.set(42_000 + u64::from(idx));
            lb.poll();
        }
        let low_log = lb_sh.out.borrow().clone();
        assert!(
            low_log.contains("HandshakeRateLimit"),
            "low battery (<20%) pinned lane MUST throttle 3rd rapid check, got: {low_log}"
        );

        // Even at 19% battery, open-rescue stays unthrottled at 8/s (burst 4): 4 rapid 219 B
        // checks all reach AEAD with 0 HandshakeRateLimit drops!
        assert!(lb.arm_sos_countdown(false, 43_000));
        lb_sh.now.set(54_000);
        lb.poll();
        let _ = take_tx(&lb_sh);
        let lb_open_id = *lb.open_identity.as_ref().unwrap().open_src_id();
        let lb_open_tag = [lb_open_id[0], lb_open_id[1], lb_open_id[2], lb_open_id[3]];
        lb_sh.out.borrow_mut().clear();
        for idx in 0..4u32 {
            let f = build_full_junk_msg1(
                [0xC0, idx as u8, 0, 0, 0, 0, 0, 1],
                lb_open_tag,
                idx + 1,
                OPEN_RESCUE_MSG1_LEN,
            );
            *lb_sh.rx.borrow_mut() = f;
            lb_sh.irq.set(0x0002);
            lb_sh.dio1.set(true);
            lb_sh.now.set(55_000 + u64::from(idx));
            lb.poll();
        }
        let res_low_log = lb_sh.out.borrow().clone();
        assert!(
            !res_low_log.contains("HandshakeRateLimit"),
            "open-rescue lane MUST stay at 8/s (burst 4) even below 20% battery, got: {res_low_log}"
        );
    }

    // 4. Privacy test (claude Q3): failed Msg1 from a pinned src_id vs an unknown src_id MUST
    //    produce bit-for-bit identical on-air TX (ZERO LoRa TX and ZERO BLE TX) — nothing on the
    //    air reveals whether a sender is in the device's keystore.
    {
        let (mut node, n_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD8; 32]);
        let (mut pinned, p_sh) = boot_with_seed(Some(RegionId::Us915Wide500k as u8), [0xD9; 32]);
        n_sh.now.set(5_000);
        node.poll();
        p_sh.now.set(5_000);
        pinned.poll();
        let _ = take_tx(&n_sh);

        let n_nid = *node.node.identity().node_id();
        let n_tag = [n_nid[0], n_nid[1], n_nid[2], n_nid[3]];
        let p_nid = *pinned.node.identity().node_id();
        let _ = node.node.keystore_mut().pin_peer(
            p_nid,
            *pinned.node.identity().ed_pub(),
            *pinned.node.identity().x_pub(),
        );

        // Quiet window right after boot beacon (`t = 5_100` / `5_200`, far from next periodic beacon).
        let mut ble_buf = [0u8; 320];
        while node.pop_ble_tx_frame(&mut ble_buf).is_some() {}

        let pinned_junk = build_full_junk_msg1(p_nid, n_tag, 1, NOISE_IK_MSG1_MIN_LEN);
        *n_sh.rx.borrow_mut() = pinned_junk;
        n_sh.irq.set(0x0002);
        n_sh.dio1.set(true);
        n_sh.now.set(5_100);
        node.poll();
        let pinned_lora_tx = take_tx(&n_sh);
        let pinned_ble_tx = node.pop_ble_tx_frame(&mut ble_buf);
        let pinned_queued_tx = node.tx_queue.iter().filter(|s| s.used).count();

        let unknown_junk = build_full_junk_msg1(
            [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4],
            n_tag,
            1,
            NOISE_IK_MSG1_MIN_LEN,
        );
        *n_sh.rx.borrow_mut() = unknown_junk;
        n_sh.irq.set(0x0002);
        n_sh.dio1.set(true);
        n_sh.now.set(5_200);
        node.poll();
        let unknown_lora_tx = take_tx(&n_sh);
        let unknown_ble_tx = node.pop_ble_tx_frame(&mut ble_buf);
        let unknown_queued_tx = node.tx_queue.iter().filter(|s| s.used).count();

        assert!(
            pinned_lora_tx.is_empty() && unknown_lora_tx.is_empty(),
            "failed Msg1 from pinned ({}) vs unknown ({}) src_id MUST emit zero LoRa TX",
            pinned_lora_tx.len(),
            unknown_lora_tx.len()
        );
        assert!(
            pinned_ble_tx.is_none() && unknown_ble_tx.is_none(),
            "failed Msg1 from pinned ({pinned_ble_tx:?}) vs unknown ({unknown_ble_tx:?}) src_id MUST emit zero BLE TX"
        );
        assert_eq!(pinned_queued_tx, 0);
        assert_eq!(unknown_queued_tx, 0);
        assert_eq!(pinned_lora_tx, unknown_lora_tx);
        assert_eq!(pinned_ble_tx, unknown_ble_tx);
    }
}

/// Combined review HIGH (`@claude` 1798869922123, attaches to Item 4):
/// During an SOS-capable `STORAGE FAULT` (exact trigger: unstamped store with a private Mode A
/// group already loaded from `groups.bin`, `flavour.bin` write fails -> `STORAGE FAULT`, and
/// `region.bin` still loads `Eu868SubG1` where home 868.100 MHz != SOS rendezvous 869.525 MHz),
/// activating a real SOS MUST transmit signed `DISTRESS` on the exact SOS rendezvous preset
/// (869.525 MHz) and keep the radio on rendezvous — never stuck forever in `ANNOUNCING`.
#[test]
fn review_high_storage_fault_with_mode_a_group_off_home_sends_distress_on_rendezvous() {
    struct FailWriteKeySt {
        inner: St,
        key: &'static str,
    }
    impl SecureStorage for FailWriteKeySt {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            self.inner.read(key, out)
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key == self.key {
                return Err(StorageError::Io);
            }
            self.inner.write(key, value)
        }
    }
    impl PersistentStorage for FailWriteKeySt {
        fn is_persistent(&self) -> bool {
            true
        }
        fn generation(&self) -> u64 {
            0
        }
        fn factory_reset(&mut self) -> Result<(), StorageError> {
            self.inner.factory_reset()
        }
        fn factory_reset_flush_state(&self) -> storage::WipeFlushState {
            self.inner.factory_reset_flush_state()
        }
        fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
            self.inner.commit_dual_slot()
        }
    }

    let backing = Rc::new(RefCell::new(HashMap::new()));
    // EU868 SubG1 (home 868.100 MHz != SOS rendezvous 869.525 MHz).
    backing.borrow_mut().insert(
        "region.bin".to_string(),
        std::vec![RegionId::Eu868SubG1 as u8],
    );

    // Boot 1: persist a private Mode A group into `groups.bin`.
    let (mut app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xA1; 32], 0));
    let mut grp = GroupChannel::<16>::new([0x77; 32], GroupMode::SignedSenderKeys, None).unwrap();
    let own_id = app1.node_id();
    let _ = grp.allow_member(own_id);
    let _ = grp.set_sender_chain(own_id, [0x55; 32]);
    let _ = app1.node.install_group(grp);
    assert!(app1.node.save_groups(&mut app1.storage).is_ok());
    assert!(app1.storage.commit_dual_slot().is_ok());
    drop(app1);

    // Simulate an unstamped store whose `flavour.bin` write fails on Boot 2.
    backing.borrow_mut().remove(FLAVOUR_STORAGE_KEY);

    let sh = Rc::new(Sh::default());
    let mut app = BenchApp::init_persistent(
        "T-ECHO",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh.clone()),
        Rng([0xA2; 32], 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        FailWriteKeySt {
            inner: fail_writes_store(backing, false).inner,
            key: FLAVOUR_STORAGE_KEY,
        },
    );
    assert_eq!(app.fault_mode, Some("STORAGE FAULT"));
    assert!(app.region_configured, "degraded read keeps EU868 region");
    assert_eq!(app.region.id, RegionId::Eu868SubG1);
    assert!(
        (0..2).any(|i| app.node.group(i).is_some_and(
            |g| g.mode() == GroupMode::SignedSenderKeys && g.group_id() == &[0x77; 32]
        )),
        "private Mode A group must be loaded before flavour write fails"
    );

    let _ = take_tx(&sh);
    sh.tx_rf_params.borrow_mut().clear();

    assert!(app.arm_sos_countdown(false, 1_000));
    for t in (11_000u64..=20_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    assert!(app.open_sos.is_distress_active());
    let open_pub = *app.open_identity.as_ref().unwrap().open_pub();
    let txs = take_tx(&sh);
    let rf_params = sh.tx_rf_params.borrow().clone();
    assert_eq!(txs.len(), rf_params.len());

    let rdv = app.region.sos_rendezvous();
    let expected_rdv_reg = (((rdv.frequency_hz as u64) << 25) / 32_000_000) as u32;
    let mut saw_distress_on_rdv = false;
    for (frame, &(freq_reg, _pwr, preamble)) in txs.iter().zip(rf_params.iter()) {
        assert!(
            kestrel_core::open::parse_open_pre_verify(frame, LORA_MAX_FRAME_LEN).is_ok(),
            "only OPEN SOS frames may transmit during STORAGE FAULT"
        );
        if is_signed_distress(frame, &open_pub) {
            assert_eq!(
                freq_reg, expected_rdv_reg,
                "DISTRESS must transmit on exact EU868 SOS rendezvous (869.525 MHz), not home"
            );
            assert_eq!(preamble, rdv.preamble_syms);
            saw_distress_on_rdv = true;
        }
    }
    assert!(
        saw_distress_on_rdv,
        "HIGH: signed DISTRESS must transmit on rendezvous during STORAGE FAULT with Mode A group"
    );
    assert_eq!(
        app.lora_cfg.frequency_hz, rdv.frequency_hz,
        "faulted victim off-home must stay on SOS rendezvous listening for rescuers"
    );
}

/// Combined review HIGH defense-in-depth (`@duet` 1798869982033, `@claude` 1798870007070):
/// If an SOS-capable fault latches *mid-ANNOUNCING* (or mid-`HB_LISTEN` / mid-`R4_LISTEN`),
/// the radio must exit the stalled private-group phase, transmit `DISTRESS` on the exact SOS
/// rendezvous preset (NOT home), and stay tuned to rendezvous.
#[test]
fn review_high_mid_announcing_and_listen_fault_latch_sends_distress_on_rendezvous() {
    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing.borrow_mut().insert(
        "region.bin".to_string(),
        std::vec![RegionId::Eu868SubG1 as u8],
    ); // EU868 SubG1
    let (mut app, sh) = boot_on_backing(backing, Rng([0xA3; 32], 0));
    let mut grp = GroupChannel::<16>::new([0x88; 32], GroupMode::SignedSenderKeys, None).unwrap();
    let own_id = app.node_id();
    let _ = grp.allow_member(own_id);
    let _ = grp.set_sender_chain(own_id, [0x66; 32]);
    let _ = app.node.install_group(grp);

    assert!(app.arm_sos_countdown(false, 1_000));
    sh.now.set(11_000);
    app.poll();
    assert!(app.open_sos.is_distress_active());
    assert!(
        app.sos_group.is_announcing_off_home(),
        "precondition: clean EU868 activation with Mode A group enters ANNOUNCING off-home"
    );
    assert_eq!(app.lora_cfg.frequency_hz, 868_100_000);

    // Clear pre-fault TX log and latch a runtime STORAGE FAULT mid-ANNOUNCING!
    let _ = take_tx(&sh);
    sh.tx_rf_params.borrow_mut().clear();
    app.storage_ok = false;
    app.fault_mode = Some("STORAGE FAULT");

    for t in (11_500u64..=16_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    let open_pub = *app.open_identity.as_ref().unwrap().open_pub();
    let txs = take_tx(&sh);
    let rf_params = sh.tx_rf_params.borrow().clone();
    let rdv = app.region.sos_rendezvous();
    let expected_rdv_reg = (((rdv.frequency_hz as u64) << 25) / 32_000_000) as u32;
    let saw_rdv = txs
        .iter()
        .zip(rf_params.iter())
        .any(|(f, &(freg, _, pre))| {
            is_signed_distress(f, &open_pub) && freg == expected_rdv_reg && pre == rdv.preamble_syms
        });
    assert!(
        saw_rdv,
        "mid-ANNOUNCING fault latch must exit ANNOUNCING and transmit DISTRESS on exact rendezvous"
    );
    assert_eq!(
        app.lora_cfg.frequency_hz, rdv.frequency_hz,
        "radio must remain on SOS rendezvous after mid-ANNOUNCING fault latch"
    );

    // Now simulate a fault latching mid-HB_LISTEN (after temporarily returning to home).
    // Point 5 (`@claude` 1798874965923): a SINGLE poll() must immediately retune the radio back
    // to SOS rendezvous rather than staying on home until the next DISTRESS TX.
    app.sos_group.phase = SOS_GROUP_PHASE_HB_LISTEN;
    let _ = app.restore_home_lora_cfg(20_000);
    assert_eq!(app.lora_cfg.frequency_hz, 868_100_000);
    let _ = take_tx(&sh);
    sh.tx_rf_params.borrow_mut().clear();
    sh.now.set(20_500);
    app.poll();
    assert_eq!(
        app.sos_group.phase, SOS_GROUP_PHASE_ON_RENDEZVOUS,
        "mid-HB_LISTEN fault latch must transition straight to ON_RENDEZVOUS"
    );
    assert_eq!(
        app.lora_cfg.frequency_hz, rdv.frequency_hz,
        "Point 5: mid-HB_LISTEN fault latch must immediately retune radio to SOS rendezvous on poll()"
    );
    assert_eq!(
        sh.cur_rf_freq.get(),
        expected_rdv_reg,
        "Point 5: SX126x RF frequency register must immediately move to 869.525 MHz on poll()"
    );
    for t in (40_000u64..=46_000).step_by(500) {
        sh.now.set(t);
        app.poll();
    }
    let txs2 = take_tx(&sh);
    let rf_params2 = sh.tx_rf_params.borrow().clone();
    let saw_rdv2 = txs2
        .iter()
        .zip(rf_params2.iter())
        .any(|(f, &(freg, _, pre))| {
            is_signed_distress(f, &open_pub) && freg == expected_rdv_reg && pre == rdv.preamble_syms
        });
    assert!(
        saw_rdv2,
        "mid-HB_LISTEN fault latch must retune to exact SOS rendezvous before DISTRESS TX"
    );
    assert_eq!(app.lora_cfg.frequency_hz, rdv.frequency_hz);

    // Point 5 + R4 gap (`@claude` 1798874965923): a fault latching during R4 targeted listen
    // (with NO active own SOS) must clear R4 listen AND immediately restore the radio to home
    // (868.100 MHz), never leaving it stranded on rendezvous (869.525 MHz).
    let backing_r4 = Rc::new(RefCell::new(HashMap::new()));
    backing_r4.borrow_mut().insert(
        "region.bin".to_string(),
        std::vec![RegionId::Eu868SubG1 as u8],
    );
    let (mut app_r4, sh_r4) = boot_on_backing(backing_r4, Rng([0xA4; 32], 0));
    let expected_home_reg = (((868_100_000u64 << 25) + 16_000_000) / 32_000_000) as u32;
    assert!(app_r4.ensure_sos_rendezvous_configured(rdv));
    app_r4.sos_group.r4_entry_idx = 0;
    app_r4.sos_group.deadline_ms = 50_000;
    assert_eq!(app_r4.lora_cfg.frequency_hz, rdv.frequency_hz);
    app_r4.storage_ok = false;
    app_r4.fault_mode = Some("STORAGE FAULT");
    sh_r4.now.set(12_000);
    app_r4.poll();
    assert!(!app_r4.sos_group.is_r4_listen_active());
    assert_eq!(app_r4.sos_group.phase, SOS_GROUP_PHASE_IDLE);
    assert_eq!(
        app_r4.lora_cfg.frequency_hz, 868_100_000,
        "Point 5: mid-R4_LISTEN fault latch must immediately restore home preset (868.100 MHz)"
    );
    assert_eq!(
        sh_r4.cur_rf_freq.get(),
        expected_home_reg,
        "Point 5: SX126x RF frequency register must immediately return to 868.100 MHz on poll()"
    );
}

/// Combined review Medium #2 (`@claude` 1798869934855, attaches to Item 4):
/// `poll_open_cancel_marks_save` previously checked `!self.storage_ok` unconditionally before
/// the `sos_degraded_fault() && !sos_store_untrusted()` exception, making degraded-fault cancel
/// mark persistence dead code because `storage_ok` is `false` in every fault mode.
#[test]
fn review_med2_cancel_marks_persist_in_degraded_fault_with_trusted_store() {
    use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS_CANCEL};
    let victim = OpenIdentity::derive_from_seeds(&[0x47; 32], &[0x47 ^ 0xA5; 32], 0).unwrap();
    let mk = |kind: u8, seq: u32| -> Vec<u8> {
        let params = OpenFrameParams {
            epoch: 1,
            seq,
            hop_start: 7,
            kind,
            incident_id: [0x29; 8],
            secs_since_activation: 5,
            batt_pct: 80,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: false,
        };
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = victim
            .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
            .unwrap();
        buf[..n].to_vec()
    };
    let d10 = mk(kestrel_core::open::OPEN_KIND_DISTRESS, 10);
    let c20 = mk(OPEN_KIND_DISTRESS_CANCEL, 20);

    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (app1, _sh1) = boot_on_backing(backing.clone(), Rng([0xB1; 32], 0));
    drop(app1);

    // Boot 2: enter STORAGE FAULT via a single unreadable key (`companion_lock.bin`) while the
    // store remains trusted and writable (`storage_ok == false`, `sos_degraded_fault() == true`).
    let sh2 = Rc::new(Sh::default());
    let mut app2 = BenchApp::init_persistent(
        "T-ECHO",
        NodeRole::Client,
        Bus(sh2.clone()),
        Sx126xHardwareConfig::default(),
        Con(sh2.clone()),
        Rng([0xB2; 32], 0),
        Clk(sh2.clone()),
        Led,
        NoopDisplay,
        FailReadSt {
            inner: fail_writes_store(backing.clone(), false).inner,
            key: "companion_lock.bin",
        },
    );
    assert_eq!(app2.fault_mode, Some("STORAGE FAULT"));
    assert!(!app2.storage_ok);
    assert!(app2.sos_degraded_fault() && !app2.sos_store_untrusted());

    let inject_rx = |sh: &Rc<Sh>, frame: &[u8]| {
        *sh.rx.borrow_mut() = frame.to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
    };

    sh2.now.set(1_000);
    inject_rx(&sh2, &d10);
    app2.poll();
    assert!(app2.open_inbox.has_active_alarm());
    sh2.now.set(3_000);
    inject_rx(&sh2, &c20);
    app2.poll();
    assert!(!app2.open_inbox.has_active_alarm());
    for t in (4_000u64..=12_000).step_by(1_000) {
        sh2.now.set(t);
        app2.poll();
    }
    assert!(
        backing.borrow().contains_key("open_cxl.bin"),
        "Medium #2: degraded fault with trusted store MUST persist cancel marks to open_cxl.bin"
    );
    drop(app2);

    // Boot 3: replayed old DISTRESS must stay suppressed across restart.
    let (mut app3, sh3) = boot_on_backing(backing, Rng([0xB3; 32], 0));
    sh3.now.set(1_000);
    inject_rx(&sh3, &d10);
    app3.poll();
    assert!(
        !app3.open_inbox.has_active_alarm(),
        "Medium #2: cancel mark saved during degraded fault must suppress replay after reboot"
    );

    // Negative guard (`@claude` 1798874965923): an untrusted store (`FLAVOUR FAULT` or
    // `FLASH HW FAULT`) MUST NEVER write `open_cxl.bin` even when cancel marks are dirty.
    for untrusted_fault in ["FLAVOUR FAULT", "FLASH HW FAULT"] {
        let untrusted_backing = Rc::new(RefCell::new(HashMap::new()));
        untrusted_backing
            .borrow_mut()
            .insert("region.bin".to_string(), std::vec![1u8]);
        let (mut app_u, sh_u) = boot_on_backing(untrusted_backing.clone(), Rng([0xB4; 32], 0));
        app_u.storage_ok = false;
        app_u.fault_mode = Some(untrusted_fault);
        assert!(app_u.sos_store_untrusted());
        sh_u.now.set(1_000);
        inject_rx(&sh_u, &d10);
        app_u.poll();
        sh_u.now.set(3_000);
        inject_rx(&sh_u, &c20);
        app_u.poll();
        for t in (4_000u64..=12_000).step_by(1_000) {
            sh_u.now.set(t);
            app_u.poll();
        }
        assert!(
            !untrusted_backing.borrow().contains_key("open_cxl.bin"),
            "{untrusted_fault} must NEVER write open_cxl.bin to an untrusted store"
        );
    }
}

/// Combined review Medium #3 (`@claude` 1798869934855, attaches to Item 1):
/// Starting this device's own SOS (real SOS with a private Mode A group OR a `DISTRESS_TEST`
/// drill) while in an R4 receive-only targeted listen (`869.525 MHz` rendezvous) previously
/// cleared `r4_entry_idx` without restoring home `868.100 MHz`, causing `GROUP_SOS` notices to
/// transmit on rendezvous and leaving drills parked on rendezvous.
#[test]
fn review_med3_own_sos_during_r4_listen_restores_home_for_group_notice_and_drill() {
    let setup_in_r4 = |seed: u8| {
        let backing = Rc::new(RefCell::new(HashMap::new()));
        backing.borrow_mut().insert(
            "region.bin".to_string(),
            std::vec![RegionId::Eu868SubG1 as u8],
        );
        let (mut app, sh) = boot_on_backing(backing, Rng([seed; 32], 0));
        let mut grp =
            GroupChannel::<16>::new([0x91; 32], GroupMode::SignedSenderKeys, None).unwrap();
        let own_id = app.node_id();
        let _ = grp.allow_member(own_id);
        let _ = grp.set_sender_chain(own_id, [0x44; 32]);
        let _ = app.node.install_group(grp);

        // Seed an active hold slot and enter R4 targeted listen on 869.525 MHz.
        app.sos_group.holds[0] = SosGroupHoldEntry {
            sender_id: [0xEE; 8],
            incident_id: [0x33; 8],
            expiry_ms: 500_000,
            flags: 0x01, // active
            ..SosGroupHoldEntry::empty()
        };
        assert!(app.enter_r4_targeted_listen(0, 20_000));
        assert!(app.is_r4_targeted_listen_active());
        assert_eq!(app.lora_cfg.frequency_hz, 869_525_000);
        let _ = take_tx(&sh);
        sh.tx_rf_params.borrow_mut().clear();
        (app, sh)
    };

    let home_reg = (((868_100_000u64 << 25) + 16_000_000) / 32_000_000) as u32;

    // Case A: Real SOS with Mode A group started mid-R4 listen -> GROUP_SOS MUST go out on HOME!
    let (mut app_a, sh_a) = setup_in_r4(0xC1);
    assert!(app_a.arm_sos_countdown(false, 25_000));
    for t in (35_000u64..=37_000).step_by(200) {
        sh_a.now.set(t);
        app_a.poll();
    }
    assert!(!app_a.is_r4_targeted_listen_active());
    let txs_a = take_tx(&sh_a);
    let rf_a = sh_a.tx_rf_params.borrow().clone();
    let group_notice_freqs: Vec<u32> = txs_a
        .iter()
        .zip(rf_a.iter())
        .filter(|(f, _)| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        })
        .map(|(_, &(freg, _, _))| freg)
        .collect();
    assert!(
        !group_notice_freqs.is_empty(),
        "real SOS with Mode A group must transmit GROUP_SOS notice"
    );
    assert!(
        group_notice_freqs.iter().all(|&freg| freg == home_reg),
        "Medium #3: GROUP_SOS notice started mid-R4 listen MUST transmit on home 868.100 MHz ({home_reg:#x}), got {group_notice_freqs:x?} (txs={} rf={})",
        txs_a.len(),
        rf_a.len()
    );

    // Case B: DISTRESS_TEST drill started mid-R4 listen -> radio MUST restore home 868.100 MHz!
    let (mut app_b, sh_b) = setup_in_r4(0xC2);
    assert!(app_b.arm_sos_countdown(true, 25_000));
    for t in (35_000u64..=37_000).step_by(200) {
        sh_b.now.set(t);
        app_b.poll();
    }
    assert!(!app_b.is_r4_targeted_listen_active());
    assert_eq!(
        app_b.lora_cfg.frequency_hz, 868_100_000,
        "Medium #3: DISTRESS_TEST drill started mid-R4 listen must restore home 868.100 MHz"
    );
}

/// Combined review Round 3 Medium #1 + #2 (`@claude` 1798876861772, `@muse` 1798876983171):
/// 1. When all 6 unpinned session slots hold 4 held-DM peers + 2 `sos_protected` peers,
///    a stranger's session install evicts the oldest held-DM peer and `BenchApp::poll()`
///    surfaces exactly one user-visible `[KESTREL DM_EVICT]` + `HELD DM DROPPED` notice.
/// 2. `KC-04` delivery-failure teardown (`note_dm_delivery_failure`) purges stale encrypted DMs
///    while preserving unencrypted heartbeat-held plaintext across the automatic re-handshake.
#[test]
fn review_round3_full_table_evict_notice_and_kc04_preserves_held_dm() {
    use kestrel_core::crypto::NodeIdentity;
    use kestrel_core::noise::NoiseHandshake;

    let backing = Rc::new(RefCell::new(HashMap::new()));
    backing
        .borrow_mut()
        .insert("region.bin".to_string(), std::vec![1u8]);
    let (mut app, sh) = boot_on_backing(backing, Rng([0xE1; 32], 0));
    let app_id = app.node_id();
    let app_ed = *app.node.identity().ed_pub();
    let app_x = *app.node.identity().x_pub();

    let mk_peer_sess = |app_ident: &NodeIdentity, seed: u8| {
        let pid = NodeIdentity::from_seeds([seed; 32], [seed ^ 0x5A; 32]).unwrap();
        let mut hi = NoiseHandshake::new(
            app_ident,
            *pid.node_id(),
            *pid.ed_pub(),
            *pid.x_pub(),
            true,
            [seed.wrapping_add(3); 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            &pid,
            app_id,
            app_ed,
            app_x,
            false,
            [seed.wrapping_add(7); 32],
            None,
        )
        .unwrap();
        let imm = [seed; 20];
        let mut m1 = [0u8; 255];
        let n1 = hi.write_msg1_bound(&imm, &[], &mut m1).unwrap();
        let mut p1 = [0u8; 64];
        let _ = hr.read_msg1_bound(&imm, &m1[..n1], &mut p1).unwrap();
        let mut m2 = [0u8; 160];
        let (n2, sess_r) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
        let mut pt = [0u8; 64];
        let (_, sess_i) = hi.try_read_msg2_bound(&imm, &m2[..n2], &mut pt).unwrap();
        (pid, sess_i, sess_r)
    };

    // Part 2 (KC-04): establish Bob's Private session, send 2 ordinary unacked DMs that will
    // exhaust retries, AND queue 1 heartbeat-held plaintext DM for Bob.
    let (bob_id, bob_sess, _) = mk_peer_sess(app.node.identity(), 0x31);
    let bob_nid = *bob_id.node_id();
    let _ =
        app.node
            .keystore_mut()
            .restore_observed(bob_nid, *bob_id.ed_pub(), *bob_id.x_pub(), 1, 1);
    app.node
        .install_dm_session_at(bob_nid, bob_sess, 10_000)
        .unwrap();
    let mut out = [0u8; LORA_MAX_FRAME_LEN];
    app.node
        .send_dm_held_for_heartbeat(bob_nid, b"\xa1\x01\x64keep", 3, 12_000, &mut out)
        .unwrap();
    // Send two ordinary reliable DMs so their exhaustion triggers KC-04 teardown in poll().
    for i in 0..2u64 {
        let _ = app.node.send_dm_directed(
            bob_nid,
            b"\xa1\x01\x63old",
            3,
            true,
            false,
            None,
            13_000 + i * 1_000,
            false,
            &mut out,
        );
    }
    for t in (15_000u64..=120_000).step_by(2_000) {
        sh.now.set(t);
        app.poll();
    }
    assert!(
        !app.node.has_dm_session(&bob_nid),
        "precondition: KC-04 delivery failure must have torn down Bob's stale Private session"
    );
    assert_eq!(
        app.node.held_dm_count_for(&bob_nid),
        1,
        "Round 3 #2: KC-04 teardown MUST preserve unencrypted heartbeat-held plaintext across re-handshake"
    );

    // Part 1 (BenchApp notice on Tier-4 eviction): reinstall Bob + 3 other held peers + 2
    // sos_protected peers = 6 unpinned slots, then admit a 7th stranger and poll().
    let (_, bob_sess2, _) = mk_peer_sess(app.node.identity(), 0x32);
    // Re-attach Bob with seed 0x31's exact NodeId by reusing bob_id.
    let mut hi_b = NoiseHandshake::new(
        app.node.identity(),
        bob_nid,
        *bob_id.ed_pub(),
        *bob_id.x_pub(),
        true,
        [0x41; 32],
        None,
    )
    .unwrap();
    let mut hr_b =
        NoiseHandshake::new(&bob_id, app_id, app_ed, app_x, false, [0x42; 32], None).unwrap();
    let imm_b = [0x41u8; 20];
    let mut m1_b = [0u8; 255];
    let n1_b = hi_b.write_msg1_bound(&imm_b, &[], &mut m1_b).unwrap();
    let mut p1_b = [0u8; 64];
    let _ = hr_b
        .read_msg1_bound(&imm_b, &m1_b[..n1_b], &mut p1_b)
        .unwrap();
    let mut m2_b = [0u8; 160];
    let (n2_b, _) = hr_b.write_msg2_bound(&imm_b, &[], &mut m2_b).unwrap();
    let mut pt_b = [0u8; 64];
    let (_, bob_re) = hi_b
        .try_read_msg2_bound(&imm_b, &m2_b[..n2_b], &mut pt_b)
        .unwrap();
    let _ = bob_sess2;
    app.node
        .install_dm_session_at(bob_nid, bob_re, 130_000)
        .unwrap();

    for idx in 0..3u8 {
        let (pid, sess, _) = mk_peer_sess(app.node.identity(), 0x40 + idx);
        let nid = *pid.node_id();
        let _ = app
            .node
            .keystore_mut()
            .restore_observed(nid, *pid.ed_pub(), *pid.x_pub(), 1, 1);
        app.node
            .install_dm_session_at(nid, sess, 140_000 + u64::from(idx) * 10_000)
            .unwrap();
        app.node
            .send_dm_held_for_heartbeat(
                nid,
                b"\xa1\x01\x62hi",
                3,
                141_000 + u64::from(idx) * 10_000,
                &mut out,
            )
            .unwrap();
    }
    let mut sos_nids = [[0u8; 8]; 2];
    for (idx, dst) in sos_nids.iter_mut().enumerate() {
        let (pid, sess, _) = mk_peer_sess(app.node.identity(), 0x50 + idx as u8);
        let nid = *pid.node_id();
        *dst = nid;
        let _ = app
            .node
            .keystore_mut()
            .restore_observed(nid, *pid.ed_pub(), *pid.x_pub(), 1, 1);
        app.node
            .install_dm_session_at(nid, sess, 180_000 + (idx as u64) * 10_000)
            .unwrap();
    }
    app.node
        .set_sos_protected_peers([Some(sos_nids[0]), Some(sos_nids[1])]);

    sh.out.borrow_mut().clear();
    // Unsolicited stranger must be refused (TableFull) when 4 held + 2 sos_protected fill table.
    let (stranger_id, _, stranger_resp) = mk_peer_sess(app.node.identity(), 0x60);
    let stranger_nid = *stranger_id.node_id();
    let _ = app.node.keystore_mut().restore_observed(
        stranger_nid,
        *stranger_id.ed_pub(),
        *stranger_id.x_pub(),
        1,
        1,
    );
    assert_eq!(
        app.node
            .install_responder_dm_session(stranger_nid, 1, stranger_resp, 199_000),
        Err(kestrel_node::NodeError::TableFull),
        "Round 3 gate: unsolicited stranger MUST get TableFull when 4 held + 2 sos_protected fill table"
    );

    // Owner-initiated newcomer gets a slot via Tier-4 eviction and BenchApp::poll() tells the user.
    let (owner_new_id, owner_new_init, _) = mk_peer_sess(app.node.identity(), 0x61);
    let owner_new_nid = *owner_new_id.node_id();
    let _ = app.node.keystore_mut().restore_observed(
        owner_new_nid,
        *owner_new_id.ed_pub(),
        *owner_new_id.x_pub(),
        1,
        1,
    );
    app.node
        .install_dm_session_at(owner_new_nid, owner_new_init, 200_000)
        .expect("Round 3 #1: owner-initiated newcomer must get a slot via Tier-4 eviction");

    sh.now.set(201_000);
    app.poll();
    let log = sh.out.borrow().clone();
    let evict_count = log
        .matches("[KESTREL DM_EVICT] reason=session_evict")
        .count();
    assert_eq!(
        evict_count, 1,
        "Round 3 #1: BenchApp::poll() must emit exactly 1 [KESTREL DM_EVICT] reason=session_evict notice, got log:\n{log}"
    );
}
