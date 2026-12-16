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
use kestrel_core::companion::{CompanionHandshake, CompanionSession};
use kestrel_core::crypto::blake2s_256_parts;
use kestrel_core::piconet::PiconetInfoRecord;
use kestrel_hal::{RngError, SecureStorage};

#[derive(Default)]
struct Sh {
    now: Cell<u64>,
    set_tx: Cell<u32>,
    tx: RefCell<Vec<Vec<u8>>>,
    rx: RefCell<Vec<u8>>,
    out: RefCell<String>,
    input: RefCell<VecDeque<u8>>,
    irq: Cell<u16>,
    dio1: Cell<bool>,
}
struct Bus(Rc<Sh>);
impl Sx126xBus for Bus {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        match buf.first().copied().unwrap_or(0) {
            0x1D => {
                let addr = u16::from_be_bytes([buf[1], buf[2]]);
                if addr == 0x0320 && buf.len() == 10 {
                    buf[4..10].copy_from_slice(b"SX1261");
                }
            }
            0x0E => self.0.tx.borrow_mut().push(buf[2..].to_vec()),
            0x83 | 0xC5 | 0xD1 | 0xD2 => {
                self.0.set_tx.set(self.0.set_tx.get() + 1);
                self.0.irq.set(0x0001);
                self.0.dio1.set(true);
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
#[derive(Default)]
struct St(Rc<RefCell<HashMap<String, Vec<u8>>>>);
impl SecureStorage for St {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let m = self.0.borrow();
        let v = m.get(key).ok_or(StorageError::NotFound)?;
        out[..v.len()].copy_from_slice(v);
        Ok(v.len())
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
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
        self.0.borrow_mut().clear();
        Ok(())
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

fn pair_comp(app: &mut A, sh: &Rc<Sh>, seed: u8) -> CompanionSession {
    sh.out.borrow_mut().clear();
    let mut hs = CompanionHandshake::new([seed; 32], [seed ^ 0x55; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    let xx2 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .unwrap()
        .to_string();
    let mut d = [0u8; 64];
    hs.read_msg2(&unhex(&xx2), &mut d).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, mut sess) = hs.write_msg3(&[], &mut m3).unwrap();
    sess.set_authorized(true);
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    assert!(app.confirm_companion_pairing(false));
    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED\n".iter());
    sh.now.set(sh.now.get() + 5);
    app.poll();
    assert!(sh.out.borrow().contains("@KS PIN_OK"));
    sh.out.borrow_mut().clear();
    sess
}

fn comp_cmd(app: &mut A, sh: &Rc<Sh>, sess: &mut CompanionSession, cmd: &str) -> String {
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
    let (mut app, sh) = boot(Some(1));
    assert!(app.region_configured);
    assert!(app.node.lora_tx_enabled());
    sh.input.borrow_mut().extend(b"factory_reset\n");
    sh.now.set(1_000);
    app.poll();
    assert!(!app.region_configured);
    assert!(!app.node.lora_tx_enabled());
    assert!(!app.enqueue_tx(&[0x44u8; 40], 1_010, "BEACON"));
}

/// Pins that `@KS SAS` and `@KS ERR pairing_rejected` are written to the serial console BEFORE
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
            if state.pending_pairing && out.contains("@KS SAS ") {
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

    sh.out.borrow_mut().clear();
    let mut hs = CompanionHandshake::new([0x33; 32], [0x66; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();

    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 ").map(str::to_string))
        .expect("expected @KS XX2");
    let xx2 = unhex(&xx2_hex);
    let mut m3 = [0u8; 128];
    hs.read_msg2(&xx2, &mut []).unwrap();
    let (n3, _sess) = hs.write_msg3(&[], &mut m3).unwrap();

    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
    sh.now.set(100);
    app.poll();
    assert!(
        saw_sas.get(),
        "@KS SAS must be emitted to SerialConsole BEFORE DisplaySink::render() runs"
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

    // Initiate Noise_XX handshake while e-paper is mid-refresh (`refreshing == true`).
    let mut hs = CompanionHandshake::new([0x51; 32], [0xA2; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 ").map(str::to_string))
        .expect("expected @KS XX2");
    let xx2 = unhex(&xx2_hex);
    let mut m3 = [0u8; 128];
    hs.read_msg2(&xx2, &mut []).unwrap();
    let (n3, _sess) = hs.write_msg3(&[], &mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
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
    let mut hhs = CompanionHandshake::new([0x61; 32], [0xB2; 32], true).unwrap();
    let n1 = hhs.write_msg1(&[], &mut m1).unwrap();
    hsh.out.borrow_mut().clear();
    hsh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    hsh.now.set(50);
    headless.poll();
    let hxx2 = unhex(
        &hsh.out
            .borrow()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2 ").map(str::to_string))
            .expect("expected headless @KS XX2"),
    );
    hhs.read_msg2(&hxx2, &mut []).unwrap();
    let (n3, _hsess) = hhs.write_msg3(&[], &mut m3).unwrap();
    hsh.out.borrow_mut().clear();
    hsh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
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
        let mut hs = CompanionHandshake::new([seed; 32], [seed ^ 0x33; 32], true).unwrap();
        let mut m1 = [0u8; 128];
        let n1 = hs.write_msg1(&[], &mut m1).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
        sh.now.set(t0);
        app.poll();
        let xx2_hex = sh
            .out
            .borrow()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2 ").map(str::to_string))
            .expect("expected @KS XX2");
        let mut m3 = [0u8; 128];
        hs.read_msg2(&unhex(&xx2_hex), &mut []).unwrap();
        let (n3, _sess) = hs.write_msg3(&[], &mut m3).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
        sh.now.set(t0 + 10);
        app.poll();
    };

    // 1. Visual dwell gate (500 ms) + hold straddling 60 s mark (confirms inside 5 s grace).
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

    // User presses at 59.5 s (`t = 60_510`): arms on this exact SAS.
    sh.now.set(60_510);
    let armed = app.pairing_sas_armed_on_press();
    assert_eq!(armed, Some(dwell_sas));
    // Clock crosses 60 s (`t = 61_200`, 60.19 s elapsed): poll() MUST defer reject during 5 s grace!
    sh.now.set(61_200);
    app.poll();
    assert!(
        app.has_pending_companion_pairing(),
        "armed hold straddling 60 s must stay pending within 5 s grace"
    );
    // Release at 61_300 (inside 5 s grace) -> enters tentative approval (`@KS AUTH_OK`), then
    // `@KS PINNED` commits the bond (`@KS PIN_OK`) cleanly!
    sh.out.borrow_mut().clear();
    sh.now.set(61_300);
    assert!(app.confirm_companion_pairing_if_armed(armed, false));
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    assert!(!app.has_pending_companion_pairing());
    assert!(app.companion.has_tentative_bond());
    assert!(
        !app.companion.is_authorized(),
        "session must stay unauthorized until host sends @KS PINNED"
    );
    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED\n".iter());
    sh.now.set(61_350);
    app.poll();
    assert!(sh.out.borrow().contains("@KS PIN_OK"));
    assert!(app.companion.is_authorized());
    assert!(!app.companion.has_tentative_bond());

    // 1b. Two-phase rollback: simulate CLI killed between `@KS AUTH_OK` and `@KS PINNED`!
    // After 10 s without `@KS PINNED`, the radio rolls back the tentative bond without persisting
    // anything to KENC flash and emits `@KS ERR pairing_not_completed`.
    app.companion.unpair_bonded_client();
    let _ = app.storage.write(COMPANION_CLIENT_STORAGE_KEY, &[]);
    start_pairing(&mut app, &sh, 0x25, 70_000);
    sh.now.set(70_500);
    let armed_rb = app.pairing_sas_armed_on_press();
    assert!(armed_rb.is_some());
    sh.out.borrow_mut().clear();
    assert!(app.confirm_companion_pairing_if_armed(armed_rb, false));
    assert!(app.companion.has_tentative_bond());
    // Rogue XX1 while tentative bond is awaiting `@KS PINNED` MUST be refused (`pairing_pending`).
    {
        let mut hs_rogue = CompanionHandshake::new([0x29; 32], [0x59; 32], true).unwrap();
        let mut m1 = [0u8; 128];
        let n1 = hs_rogue.write_msg1(&[], &mut m1).unwrap();
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
        sh.now.set(71_000);
        app.poll();
        assert!(
            sh.out.borrow().contains("@KS ERR pairing_pending"),
            "XX1 during tentative window must be rejected, got: {}",
            sh.out.borrow()
        );
        assert!(app.companion.has_tentative_bond());
    }
    // Host never sends `@KS PINNED`; advance 9.9 s -> still tentative; 10.0 s -> rolled back!
    sh.now.set(80_499);
    app.poll();
    assert!(app.companion.has_tentative_bond());
    sh.out.borrow_mut().clear();
    sh.now.set(80_500);
    app.poll();
    assert!(!app.companion.has_tentative_bond());
    assert!(!app.companion.is_authorized());
    assert!(
        !app.has_pending_companion_pairing(),
        "10 s rollback must clear the tentative session so fresh XX1 is not stuck"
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

    // 2. Second pairing immediately after 10 s rollback (NO manual unpair!): fresh XX1 MUST be
    //    accepted, then hold past 5 s grace (65 s) expires; new press after 60 s never arms;
    //    2 timeouts in a row trigger visible 30 s cooldown.
    start_pairing(&mut app, &sh, 0x22, 100_000);
    sh.now.set(159_500);
    let armed2 = app.pairing_sas_armed_on_press();
    assert!(armed2.is_some());
    sh.now.set(165_010); // 65.00 s elapsed -> grace expired!
    app.poll();
    assert!(
        !app.has_pending_companion_pairing(),
        "hold exceeding 5 s grace must time out"
    );
    assert!(sh.out.borrow().contains("@KS ERR pairing_timeout"));

    // Timeout #2 (without holding) -> triggers 30 s cooldown; new press at >= 60 s must NOT arm!
    start_pairing(&mut app, &sh, 0x23, 200_000);
    sh.now.set(260_010);
    assert_eq!(
        app.pairing_sas_armed_on_press(),
        None,
        "new press started at/after 60 s must never arm"
    );
    app.poll();
    assert!(!app.has_pending_companion_pairing());
    assert!(sh
        .out
        .borrow()
        .contains("@KS ERR pairing_timeout cooldown=30s"));

    // Attempting a new XX1 during cooldown emits visible remaining seconds!
    let mut hs_cd = CompanionHandshake::new([0x24; 32], [0x55; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs_cd.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(265_010); // 25 s remaining in 30 s cooldown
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
    let mut hs = CompanionHandshake::new([0x33; 32], [0x44; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX1 {}\n", hex_enc(&m1[..n1])).bytes());
    sh.now.set(50);
    app.poll();
    let xx2 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 ").map(str::to_string))
        .unwrap();
    hs.read_msg2(&unhex(&xx2), &mut []).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, _) = hs.write_msg3(&[], &mut m3).unwrap();
    sh.input
        .borrow_mut()
        .extend(std::format!("@KS XX3 {}\n", hex_enc(&m3[..n3])).bytes());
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

    // MUST 1 guard: failing factory reset sets visible "FACTORY RESET ERR" headline AND poisons
    // `storage_ok = false` unconditionally so no subsequent write can seal under a zeroed DEK.
    assert!(!app.trigger_factory_reset_recovery());
    assert!(
        !app.storage_ok,
        "failed factory_reset_recovery must poison storage_ok unconditionally"
    );
    assert_eq!(
        core::str::from_utf8(&app.headline[..app.headline_len]).unwrap(),
        "FACTORY RESET ERR"
    );
}
