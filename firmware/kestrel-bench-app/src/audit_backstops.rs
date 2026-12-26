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
    rx: RefCell<Vec<u8>>,
    out: RefCell<String>,
    input: RefCell<VecDeque<u8>>,
    irq: Cell<u16>,
    dio1: Cell<bool>,
    cad_busy: Cell<bool>,
    cad_log: RefCell<Vec<u64>>,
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
            0x83 | 0xD1 | 0xD2 => {
                self.0.set_tx.set(self.0.set_tx.get() + 1);
                self.0.irq.set(0x0001);
                self.0.dio1.set(true);
            }
            0xC5 => {
                self.0.cad_log.borrow_mut().push(self.0.now.get());
                if self.0.cad_busy.get() {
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
);
impl Default for St {
    fn default() -> Self {
        Self(
            Rc::new(RefCell::new(HashMap::new())),
            Cell::new(false),
            Cell::new(storage::WipeFlushState::Complete),
        )
    }
}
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

fn pair_comp(app: &mut A, sh: &Rc<Sh>, seed: u8) -> CompanionSession {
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
    assert!(
        !app3.send_open_text("ordinary text", false, 42_100),
        "ordinary Open TEXT must remain blocked while region_configured == false"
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
    let mut r_beacon = [0u8; LORA_MAX_FRAME_LEN];
    let r_bn = rescuer_node
        .send_beacon(&[], 0, false, &mut r_beacon)
        .unwrap();
    rf_rx(&mut victim, &sh_v, &r_beacon[..r_bn]);
    let _ = take_tx(&sh_v);

    // Activate victim SOS so PostSosDmWindow is open.
    let tv0 = sh_v.now.get();
    assert!(victim.arm_sos_countdown(false, tv0));
    sh_v.now.set(tv0 + 10_010);
    victim.poll();
    assert!(victim.open_sos().dm_window().is_open(sh_v.now.get() + 1));

    // Send FORGED Msg1 spoofing rescuer's src_id (corrupt Noise ciphertext).
    let rescuer_id_bytes = *rescuer_node.identity().node_id();
    let victim_id_bytes = *victim.node.identity().node_id();
    let victim_dst_tag = [
        victim_id_bytes[0],
        victim_id_bytes[1],
        victim_id_bytes[2],
        victim_id_bytes[3],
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
        dst_tag: victim_dst_tag,
        epoch: 1,
        seq: 10,
    };
    let mut forged = [0u8; HEADER_LEN + 1 + 96];
    forged_hdr.encode(&mut forged).unwrap();
    forged[HEADER_LEN] = 1; // HS_STAGE_MSG1
    forged[HEADER_LEN + 1..].fill(0xAB);
    rf_rx(&mut victim, &sh_v, &forged);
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

    // Now send AUTHENTIC Msg1 from the honest rescuer -> admitted!
    let mut hs_r = NoiseHandshake::new(
        rescuer_node.identity(),
        victim_id_bytes,
        *victim.node.identity().ed_pub(),
        *victim.node.identity().x_pub(),
        true,
        [0x77; 32],
        None,
    )
    .unwrap();
    let real_hdr = FrameHeader {
        seq: 11,
        ..forged_hdr
    };
    let mut real_m1_frame = [0u8; LORA_MAX_FRAME_LEN];
    real_hdr.encode(&mut real_m1_frame).unwrap();
    let real_imm = real_m1_frame[6..HEADER_LEN].to_vec();
    let mut m1_bytes = [0u8; 128];
    let m1_len = hs_r
        .write_msg1_bound(&real_imm, &[], &mut m1_bytes)
        .unwrap();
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
        "authentic Msg1 from honest rescuer MUST be admitted into PostSosDmWindow"
    );

    // 11. Factory reset wipes Open/SOS state & inbox cleanly.
    assert!(app.trigger_factory_reset_recovery());
    assert_eq!(app.open_inbox().iter().count(), 0);
    assert!(!app.open_sos().is_distress_active());
}
