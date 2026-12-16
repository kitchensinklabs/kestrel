// SPDX-License-Identifier: Apache-2.0 OR MIT
//! In-crate mutant-killing backstop tests for PR #6 (`KC-97`/`KC-98` Mode A SKD recovery,
//! two-slot handshake isolation, dedicated recovery duty counter, responder reply backoff,
//! watermark monotonicity, coalescing, and table eviction invariants).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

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
use kestrel_hal::{RngError, SecureStorage};

#[derive(Default)]
struct Sh {
    now: Cell<u64>,
    out: RefCell<String>,
    input: RefCell<VecDeque<u8>>,
    tx: RefCell<Vec<Vec<u8>>>,
    rx: RefCell<Vec<u8>>,
    irq: Cell<u16>,
    dio1: Cell<bool>,
    cad_busy_once: Cell<bool>,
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
            0x83 => {
                self.0.irq.set(0x0001);
                self.0.dio1.set(true);
            }
            0xC5 => {
                if self.0.cad_busy_once.replace(false) {
                    // IRQ_CAD_DONE (0x0080) | IRQ_CAD_DETECTED (0x0100) -> RadioError::ChannelBusy
                    self.0.irq.set(0x0180);
                } else {
                    self.0.irq.set(0x0080);
                }
                self.0.dio1.set(true);
            }
            0x12 => {
                let [hi, lo] = self.0.irq.get().to_be_bytes();
                buf[2] = hi;
                buf[3] = lo;
            }
            0x02 => {
                let m = u16::from_be_bytes([buf[1], buf[2]]);
                self.0.irq.set(self.0.irq.get() & !m);
                if self.0.irq.get() == 0 {
                    self.0.dio1.set(false);
                }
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

fn boot_seed(seed: [u8; 32]) -> (A, Rc<Sh>) {
    let sh = Rc::new(Sh::default());
    let st = St::default();
    // Seed persisted US915 region (`1`) so PR #6 unit tests operate past PR #10's Receive-Only gate.
    st.0.borrow_mut()
        .insert(REGION_STORAGE_KEY.to_string(), std::vec![1u8]);
    let app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig {
            cad_before_tx: true,
            ..Default::default()
        },
        Con(sh.clone()),
        Rng(seed, 0),
        Clk(sh.clone()),
        Led,
        NoopDisplay,
        st,
    );
    (app, sh)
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
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED\n");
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

fn exchange_beacons(a: &mut A, sa: &Rc<Sh>, b: &mut A, sb: &Rc<Sh>) {
    let mut f = [0u8; LORA_MAX_FRAME_LEN];
    let na = a.node.send_beacon(&[], 1, false, &mut f).unwrap();
    rf_rx(b, sb, &f[..na]);
    let nb = b.node.send_beacon(&[], 1, false, &mut f).unwrap();
    rf_rx(a, sa, &f[..nb]);
}

/// Kills N1 (min spacing 65s), N2 (watermark ignored), O1 (watermark overwritten by older),
/// O3 (evict stopped first), P3/P3b (unchanged/delivered reset attempts), P5/P5b (re-arm backoff),
/// and P9 (ever_synced never set), plus pins auth-traffic outage backoff reset.
#[test]
fn pr6_m1_state_machine_spacing_watermark_eviction_rearm_and_anti_reset() {
    let mut tbl = [SkdRecoveryState::empty(); 16];
    let p = [0x11u8; 8];

    // O1 + N2: watermark is strictly monotonic and GroupDelivered requires strictly greater (epoch, seq).
    skd_recovery_record_attempt(&mut tbl, 0, p, 100, true, 2, 10);
    skd_recovery_record_attempt(&mut tbl, 0, p, 200, true, 2, 5);
    assert_eq!(
        (tbl[0].last_trigger_epoch, tbl[0].last_trigger_seq),
        (2, 10),
        "O1: older trigger must not overwrite newer watermark"
    );
    assert!(
        !skd_recovery_on_group_delivered(&mut tbl, 0, p, 2, 10),
        "N2: delivery at/behind trigger watermark must not clear pending recovery"
    );
    assert!(
        skd_recovery_on_group_delivered(&mut tbl, 0, p, 2, 11),
        "N2: delivery strictly above trigger watermark must clear pending recovery"
    );
    // P3b + P9: GroupDelivered preserves attempts and sets ever_synced = true.
    assert_eq!(
        tbl[0].attempts, 2,
        "P3b: GroupDelivered must not reset attempts"
    );
    assert!(
        tbl[0].ever_synced,
        "P9: GroupDelivered must set ever_synced"
    );

    // P3: SenderKeyUnchanged clears unanswered_reqs without resetting attempts.
    skd_recovery_record_attempt(&mut tbl, 0, p, 400, true, 2, 20);
    assert_eq!(tbl[0].attempts, 3);
    assert_eq!(tbl[0].unanswered_reqs, 1);
    skd_recovery_on_unchanged(&mut tbl, 0, p);
    assert_eq!(tbl[0].unanswered_reqs, 0);
    assert_eq!(
        tbl[0].attempts, 3,
        "P3: SenderKeyUnchanged must not reset attempts"
    );

    // N1 + P9: SenderKeyInstalled resets attempts, sets ever_synced, enforces 65s min spacing.
    tbl[0].ever_synced = false;
    skd_recovery_on_synced(&mut tbl, 0, p);
    assert_eq!(tbl[0].attempts, 0);
    assert!(
        tbl[0].ever_synced,
        "P9: SenderKeyInstalled must set ever_synced"
    );
    assert_eq!(
        tbl[0].next_allowed_s,
        400 + SKD_RECOVERY_MIN_SPACING_S,
        "N1: min spacing must be 65s"
    );
    assert!(!skd_recovery_can_schedule(&tbl, 0, p, 400 + 64));
    assert!(skd_recovery_can_schedule(&tbl, 0, p, 400 + 65));

    // P5 + P5b + P9: exponential stop-rearm schedule differs for ever_synced vs never_synced and reaches 86400s.
    let mut t_sync = [SkdRecoveryState::empty(); 16];
    let mut t_never = [SkdRecoveryState::empty(); 16];
    skd_recovery_record_attempt(&mut t_sync, 0, p, 10, true, 1, 1);
    skd_recovery_on_synced(&mut t_sync, 0, p); // ever_synced = true
    let mut now_s = 1_000u32;
    let mut deltas_sync = Vec::new();
    let mut deltas_never = Vec::new();
    for step in 0..11u32 {
        now_s += 100_000;
        skd_recovery_record_attempt(&mut t_sync, 0, p, now_s, true, 1, step + 10);
        skd_recovery_record_attempt(&mut t_never, 0, p, now_s, true, 1, step + 10);
        if step >= 4 {
            deltas_sync.push(t_sync[0].next_allowed_s - now_s);
            deltas_never.push(t_never[0].next_allowed_s - now_s);
        }
    }
    assert_eq!(
        deltas_sync,
        std::vec![3_600, 3_600, 7_200, 14_400, 28_800, 86_400, 86_400],
        "P5/P5b/P9: ever_synced re-arm backoff schedule"
    );
    assert_eq!(
        deltas_never,
        std::vec![3_600, 7_200, 14_400, 28_800, 57_600, 86_400, 86_400],
        "P5/P5b/P9: never_synced re-arm backoff schedule"
    );

    // One-way outage recovery: authenticated unicast pulls 24h backoff in to +65s WITHOUT
    // resetting stop_rearms (Must-Fix #1), recording last_pull_s to enforce once per stop period.
    skd_recovery_on_peer_auth_traffic(&mut t_sync, p, now_s + 10);
    assert_eq!(t_sync[0].stop_rearms, 6);
    assert_eq!(t_sync[0].last_pull_s, now_s + 10);
    assert_eq!(t_sync[0].next_allowed_s, now_s + 10 + 65);
    assert_eq!(t_sync[0].attempts, SKD_RECOVERY_MAX_ATTEMPTS);

    // O3: table full -> active entry evicted before stopped entry.
    let mut full = [SkdRecoveryState::empty(); 16];
    for (i, slot) in full.iter_mut().enumerate() {
        slot.used = true;
        slot.group_idx = 0;
        slot.peer_id = [i as u8 + 1; 8];
        slot.attempts = if i == 0 { SKD_RECOVERY_MAX_ATTEMPTS } else { 1 };
        slot.last_attempt_s = 10 + i as u32;
    }
    let _ = skd_recovery_slot_mut(&mut full, 0, [0xEE; 8]);
    assert!(
        full.iter().any(|e| e.used && e.peer_id == [1u8; 8]),
        "O3: stopped member must NOT be evicted while active entries exist"
    );
}

/// Kills N6 (ACK clears unanswered), O2 (coalesced installs counted in hourly cap),
/// O4 (rekey/revoke clears groups_dirty), and P6/P6b (18s coalescing anchored to recent recovery attempt).
#[test]
fn pr6_m2_ack_clear_coalescing_caps_and_rekey_dirty() {
    let (mut a, sa) = boot_seed([0x21; 32]);
    let (mut b, sb) = boot_seed([0x22; 32]);
    exchange_beacons(&mut a, &sa, &mut b, &sb);

    // Pair companions and form a 2-node group.
    let mut ca = pair_comp(&mut a, &sa, 0xA1);
    let mut cb = pair_comp(&mut b, &sb, 0xB1);
    let a_hex = hex_enc(&a.node_id());
    let b_hex = hex_enc(&b.node_id());
    let gc = comp_cmd(&mut a, &sa, &mut ca, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("pin {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("pin {a_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_add 0 {a_hex}")).contains("ok"));

    // O4: companion `rekey` and `group_revoke` must clear `groups_dirty` after immediate save.
    assert!(comp_cmd(&mut a, &sa, &mut ca, "rekey").contains("saved=true"));
    assert!(
        !a.node.groups_needs_persist(),
        "O4: companion rekey must clear groups_dirty after immediate save"
    );
    assert!(comp_cmd(
        &mut a,
        &sa,
        &mut ca,
        &std::format!("group_revoke 0 {b_hex}")
    )
    .contains("saved=true"));
    assert!(
        !a.node.groups_needs_persist(),
        "O4: companion group_revoke must clear groups_dirty after immediate save"
    );
    // Re-add B and establish DM between A and B.
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("dm_init {b_hex}")).contains("ok"));
    for _ in 0..8 {
        sa.now.set(sa.now.get() + 500);
        sb.now.set(sb.now.get() + 500);
        a.poll();
        b.poll();
        for f in take_tx(&sa) {
            rf_rx(&mut b, &sb, &f);
        }
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert!(a.node.has_dm_session(&b.node_id()));
    assert!(b.node.has_dm_session(&a.node_id()));

    // N6: ACK_RECEIPT clears unanswered_reqs for that peer.
    let now_s = (sa.now.get() / 1_000) as u32;
    skd_recovery_record_attempt(
        &mut a.skd_recovery_states,
        0,
        b.node_id(),
        now_s,
        true,
        1,
        1,
    );
    assert_eq!(
        skd_recovery_unanswered(&a.skd_recovery_states, 0, b.node_id()),
        1
    );
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("dm {b_hex} ping")).contains("ok"));
    for _ in 0..6 {
        sa.now.set(sa.now.get() + 500);
        sb.now.set(sb.now.get() + 500);
        a.poll();
        b.poll();
        for f in take_tx(&sa) {
            rf_rx(&mut b, &sb, &f);
        }
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert_eq!(
        skd_recovery_unanswered(&a.skd_recovery_states, 0, b.node_id()),
        0,
        "N6: verified ACK_RECEIPT must clear unanswered_reqs"
    );

    // P6 + P6b + O2: SKD reply arriving after `pending_skd_recovery` was cleared (within 30s of
    // `last_attempt_s`) must schedule an 18s coalesced save AND increment the hourly save counter.
    let t_now = sb.now.get() + 60_000;
    sb.now.set(t_now);
    sa.now.set(t_now);
    b.skd_deferred_save_due_ms = None;
    b.last_skd_save_ms = 0;
    b.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    b.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    let now_b_s = (t_now / 1_000) as u32;
    skd_recovery_record_attempt(
        &mut b.skd_recovery_states,
        0,
        a.node_id(),
        now_b_s.saturating_sub(2),
        true,
        1,
        5,
    );
    let first_before = b.skd_first_saves_this_hour;
    let repeat_before = b.skd_repeat_saves_this_hour;
    assert!(comp_cmd(&mut a, &sa, &mut ca, "rekey").contains("ok"));
    for _ in 0..6 {
        sa.now.set(sa.now.get() + 500);
        a.poll();
        for f in take_tx(&sa) {
            sb.now.set(sa.now.get());
            rf_rx(&mut b, &sb, &f);
        }
    }
    let due = b
        .skd_deferred_save_due_ms
        .expect("P6/P6b: recovery-triggered SKD must defer commit via 18s coalescing");
    assert!(
        due >= sb.now.get() + 10_000,
        "P6: recovery coalescing window must be 18s (not 0 or 4s), due={due} now={}",
        sb.now.get()
    );
    assert!(
        b.skd_first_saves_this_hour > first_before || b.skd_repeat_saves_this_hour > repeat_before,
        "O2: coalesced SKD install must count against hourly SKD save caps"
    );
}

/// Kills N7 (old session kept across Msg1), P1/P1b (owner 120s TTL), P2/P2b (dedicated recovery
/// slot), P7 (Msg2 cross-slot fallback), P8 (recovery Msg1 tie-break), P10 (25s dedup window),
/// plus pins same-peer recovery->owner promotion and responder reply backoff.
#[test]
fn pr6_m3_two_slots_expiry_tiebreak_fallback_dedup_and_reply_backoff() {
    let (mut a, sa) = boot_seed([0x31; 32]);
    let (mut b, sb) = boot_seed([0x32; 32]);
    let (mut c, sc) = boot_seed([0x33; 32]);
    exchange_beacons(&mut a, &sa, &mut b, &sb);
    exchange_beacons(&mut a, &sa, &mut c, &sc);
    sa.now.set(10_000);
    sb.now.set(10_000);
    sc.now.set(10_000);

    // P1 + P1b + P10: owner handshake dedups within 25s, stays alive at 119s, expires at 120s.
    assert!(a.initiate_dm_to(c.node_id(), 10_000));
    let init0 = a.pending_hs.as_ref().unwrap().initiated_ms;
    assert_eq!(init0, 10_000);
    assert!(a.initiate_dm_to(c.node_id(), 20_000));
    assert_eq!(
        a.pending_hs.as_ref().unwrap().initiated_ms,
        10_000,
        "P10: second owner initiate within 25s must not clobber pending_hs"
    );
    sa.now.set(10_000 + 119_000);
    a.poll();
    assert!(
        a.pending_hs.is_some(),
        "P1b: owner pending_hs must survive up to 119s (not expire at 25s)"
    );
    sa.now.set(10_000 + 120_000);
    a.poll();
    assert!(
        a.pending_hs.is_none(),
        "P1: owner pending_hs must expire at 120s"
    );

    // P2/P2b: owner pending_hs to absent peer C does NOT block recovery handshake to peer B.
    let t = sa.now.get() + 5_000;
    sa.now.set(t);
    assert!(a.initiate_dm_to(c.node_id(), t));
    assert_eq!(a.pending_hs.as_ref().map(|p| p.peer_id), Some(c.node_id()));
    a.pending_skd_recovery[0] = PendingSkdRecovery {
        used: true,
        group_idx: 0,
        via_ble: false,
        hs_started: false,
        hs_established: false,
        peer_id: b.node_id(),
        trigger_epoch: 1,
        trigger_seq: 1,
        next_action_ms: t,
        expires_ms: t + 120_000,
    };
    a.poll_skd_recovery(t + 2_000);
    assert_eq!(
        a.pending_recovery_hs.as_ref().map(|p| p.peer_id),
        Some(b.node_id()),
        "P2/P2b: pending owner handshake to C must not block recovery handshake to B"
    );
    assert_eq!(
        a.pending_hs.as_ref().map(|p| p.peer_id),
        Some(c.node_id()),
        "recovery slot must leave owner slot untouched"
    );

    // Same-peer promotion: owner `dm_init` to B while recovery slot already has a fresh Msg1 to B
    // promotes recovery slot into `pending_hs` without sending a second crossing Msg1.
    let q_before = a.tx_queue.iter().filter(|s| s.used).count();
    assert!(a.initiate_dm_to(b.node_id(), t + 3_000));
    assert!(a.pending_recovery_hs.is_none());
    assert_eq!(a.pending_hs.as_ref().map(|p| p.peer_id), Some(b.node_id()));
    assert_eq!(
        a.tx_queue.iter().filter(|s| s.used).count(),
        q_before,
        "same-peer owner dm_init must promote in-flight recovery Msg1 without queuing a second Msg1"
    );

    // N7 + P7: cross-slot Msg2 fallback when both slots point to the same peer (direct state setup)
    // AND existing DM session stays intact across recovery Msg1.
    a.pending_hs = None;
    a.pending_recovery_hs = None;
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    let t2 = t + 40_000;
    sa.now.set(t2);
    sb.now.set(t2);
    assert_eq!(
        a.initiate_dm_to_via_inner(b.node_id(), t2, false, true),
        HsStartResult::Sent
    );
    let mut rec_msg1 = None;
    for _ in 0..4 {
        sa.now.set(sa.now.get() + 250);
        a.poll();
        for f in take_tx(&sa) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            {
                rec_msg1 = Some(f);
            }
        }
    }
    let rec_msg1 = rec_msg1.expect("recovery Msg1");
    // Feed recovery Msg1 to B so B generates matching Msg2.
    rf_rx(&mut b, &sb, &rec_msg1);
    let mut rec_msg2 = None;
    for _ in 0..8 {
        sb.now.set(sb.now.get() + 250);
        b.poll();
        for f in take_tx(&sb) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            {
                rec_msg2 = Some(f);
            }
        }
    }
    let rec_msg2 = rec_msg2.expect("recovery Msg2");
    // Place a DIFFERENT owner handshake to B in `pending_hs` alongside `pending_recovery_hs` to B.
    let peer_b = *a.node.keystore().get(&b.node_id()).unwrap();
    let other_hs = NoiseHandshake::new(
        a.node.identity(),
        peer_b.node_id,
        peer_b.ed_pub,
        peer_b.x_pub,
        true,
        [0x5Au8; 32],
        None,
    )
    .unwrap();
    a.pending_hs = Some(PendingHandshake {
        peer_id: b.node_id(),
        hs: other_hs,
        initiated_ms: t2,
    });
    // Deliver recovery Msg2: owner slot fails verification, cross-slot fallback matches recovery slot!
    rf_rx(&mut a, &sa, &rec_msg2);
    assert!(
        a.pending_recovery_hs.is_none() && a.node.has_dm_session(&b.node_id()),
        "P7: Msg2 cross-slot fallback must verify against pending_recovery_hs"
    );
    assert!(
        a.pending_hs.is_some(),
        "P7: matching recovery Msg2 must not clear unmatched owner slot"
    );
    // N7: now with an active DM session to B, a fresh recovery Msg1 keeps the old session intact.
    a.pending_hs = None;
    let t3 = sa.now.get() + 30_000;
    sa.now.set(t3);
    assert_eq!(
        a.initiate_dm_to_via_inner(b.node_id(), t3, false, true),
        HsStartResult::Sent
    );
    assert!(
        a.node.has_dm_session(&b.node_id()),
        "N7: recovery Msg1 must not remove existing live DM session before Msg2"
    );

    // P8: recovery Msg1 tie-breaker drops incoming crossing Msg1 when local NodeId > peer NodeId.
    let (winner, sw, loser, sl) = if a.node_id() > b.node_id() {
        (&mut a, &sa, &mut b, &sb)
    } else {
        (&mut b, &sb, &mut a, &sa)
    };
    winner.pending_hs = None;
    winner.pending_recovery_hs = None;
    let tw = sw.now.get() + 30_000;
    sw.now.set(tw);
    sl.now.set(tw);
    assert_eq!(
        winner.initiate_dm_to_via_inner(loser.node_id(), tw, false, true),
        HsStartResult::Sent
    );
    // Loser sends a crossing Msg1 to winner.
    loser.pending_hs = None;
    loser.pending_recovery_hs = None;
    assert!(loser.initiate_dm_to(winner.node_id(), tw));
    let mut loser_m1 = None;
    for _ in 0..4 {
        sl.now.set(sl.now.get() + 250);
        loser.poll();
        for f in take_tx(sl) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            {
                loser_m1 = Some(f);
            }
        }
    }
    let loser_m1 = loser_m1.expect("loser Msg1");
    let _ = take_tx(sw);
    winner.tx_queue.iter_mut().for_each(|s| s.used = false);
    rf_rx(winner, sw, &loser_m1);
    let mut winner_sent_m2 = false;
    for _ in 0..6 {
        sw.now.set(sw.now.get() + 250);
        winner.poll();
        for f in take_tx(sw) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
            {
                winner_sent_m2 = true;
            }
        }
    }
    assert!(
        !winner_sent_m2,
        "P8: recovery tie-breaker must drop loser's crossing Msg1 without sending Msg2"
    );

    // Responder reply backoff: 60 -> 120 -> 240 -> 480 -> 900s, reset on key rotation.
    let mut cool = [SkdReplyRate::empty(); 16];
    let p = [0x99; 8];
    skd_req_reply_record(&mut cool, 0, p, 100);
    assert!(skd_req_reply_cooldown_active(&cool, 0, p, 159));
    assert!(!skd_req_reply_cooldown_active(&cool, 0, p, 160));
    skd_req_reply_record(&mut cool, 0, p, 160);
    assert!(skd_req_reply_cooldown_active(&cool, 0, p, 160 + 119));
    assert!(!skd_req_reply_cooldown_active(&cool, 0, p, 160 + 120));
    skd_req_reply_reset_group(&mut cool, 0);
    assert!(skd_req_reply_cooldown_active(&cool, 0, p, 160 + 59));
    assert!(!skd_req_reply_cooldown_active(&cool, 0, p, 160 + 60));
}

/// Kills responder-replies-outside-cap (`d6_hostile_requester_reply_airtime`):
/// On EU 1%, hostile member B injects a fresh `SenderKeyReq` every 61 s for 60 min straight into A.
/// A's replies must be backed off and metered under recovery's own rolling 50% sub-budget, keeping
/// recovery airtime well below 18_000 ms and allowing 6/6 of A's own group texts to transmit.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m4_hostile_requester_eu_replies_capped_and_owner_texts_succeed() {
    let (mut a, sa) = boot_seed([0x41; 32]);
    let (mut b, sb) = boot_seed([0x42; 32]);
    exchange_beacons(&mut a, &sa, &mut b, &sb);
    let mut ca = pair_comp(&mut a, &sa, 0xC1);
    let mut cb = pair_comp(&mut b, &sb, 0xC2);
    let a_hex = hex_enc(&a.node_id());
    let b_hex = hex_enc(&b.node_id());

    let gc = comp_cmd(&mut a, &sa, &mut ca, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("pin {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("pin {a_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_add 0 {a_hex}")).contains("ok"));
    // Switch A to EU 1% (`eu868_1`: 36_000 ms/h) and flush rolling window, then establish DM.
    assert!(comp_cmd(&mut a, &sa, &mut ca, "region eu868_1").contains("ok"));
    let mut t = sa.now.get().max(sb.now.get()) + 3_700_000;
    sa.now.set(t);
    sb.now.set(t);
    a.poll();
    b.poll();
    let _ = take_tx(&sa);
    let _ = take_tx(&sb);
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("dm_init {a_hex}")).contains("ok"));
    for _ in 0..30 {
        t += 500;
        sa.now.set(t);
        sb.now.set(t);
        a.poll();
        b.poll();
        for f in take_tx(&sa) {
            rf_rx(&mut b, &sb, &f);
        }
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
        if a.node.has_dm_session(&b.node_id())
            && b.node.has_dm_session(&a.node_id())
            && a.node.pending_reliable_dm_count() == 0
            && b.node.pending_reliable_dm_count() == 0
            && a.tx_queue.iter().all(|s| !s.used)
            && b.tx_queue.iter().all(|s| !s.used)
        {
            break;
        }
    }
    assert!(a.node.has_dm_session(&b.node_id()));
    assert!(b.node.has_dm_session(&a.node_id()));
    assert_eq!(a.node.pending_reliable_dm_count(), 0);
    sa.out.borrow_mut().clear();

    let id_a = a.node_id();
    let mut skd_replies = 0usize;
    let mut own_texts = 0usize;
    let mut req_built = 0usize;
    for min in 0..60u64 {
        // Hostile B ignores its own backoff and injects a fresh SenderKeyReq every minute.
        let mut req_buf = [0u8; LORA_MAX_FRAME_LEN];
        match b
            .node
            .build_sender_key_req_dm(0, id_a, 3, false, t, &mut req_buf)
        {
            Ok(rn) => {
                req_built += 1;
                rf_rx(&mut a, &sa, &req_buf[..rn]);
            }
            Err(e) => panic!("build_sender_key_req_dm failed at min {min}: {e:?}"),
        }
        // Advance 58 s letting A drain any SKD reply.
        for _ in 0..58 {
            t += 1_000;
            sa.now.set(t);
            a.poll();
            for f in take_tx(&sa) {
                if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
                {
                    skd_replies += 1;
                }
            }
        }
        if min % 10 == 9 {
            a.select_peer_by_index(None);
            a.send_group_text("owner text");
            for _ in 0..4 {
                t += 500;
                sa.now.set(t);
                a.poll();
                for f in take_tx(&sa) {
                    if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                        .is_ok_and(|h| h.frame_type == FrameType::GroupData)
                    {
                        own_texts += 1;
                    }
                }
            }
        } else {
            t += 2_000;
        }
    }
    assert_eq!(req_built, 60);
    assert!(
        (4..=24).contains(&skd_replies),
        "hostile requester reliable replies + retries must back off & stay bounded (got {skd_replies}, expected 4..=24); out={}",
        sa.out.borrow()
    );
    assert!(
        a.node.recovery_reply_tx_airtime_ms() <= 12_600,
        "responder reply rolling airtime must stay within 35% EU 1% cap (got {} ms)",
        a.node.recovery_reply_tx_airtime_ms()
    );
    assert!(
        a.node.recovery_tx_airtime_ms() <= 18_000,
        "recovery rolling airtime must stay within 50% EU 1% cap (got {} ms)",
        a.node.recovery_tx_airtime_ms()
    );
    assert!(
        a.node.recovery_reply_tx_airtime_ms() > 0 && a.node.recovery_tx_airtime_ms() > 0,
        "SKD replies and retries must be metered in recovery & reply rolling airtime counters"
    );
    assert!(
        a.node.has_dm_session(&b.node_id()),
        "hostile requester dropping ACKs on SenderKeyReq replies must NOT trigger responder KC-04 session teardown"
    );
    assert_eq!(
        own_texts, 6,
        "victim must transmit 6/6 own group texts under hostile SenderKeyReq flood"
    );
}

/// Kills S5 (unchanged-key noop), P3 (unchanged resets attempts), K1 (CAD re-queue drops recovery
/// class), K3/K4 (poll gates dropped for SKD_REQ & recovery Msg1), K5 (auth reset before stop),
/// K6 (recovery Msg1 not charged), R2 (charged at enqueue), R8 (same-peer reuse + non-attempt),
/// R9 (tx-time recovery gate removed), R11 (auth-traffic rearm reset + once-per-rearm limit),
/// and exercises all `TxClass` variants (`Local`, `Relay`, `Bridge`, `Recovery`, `RecoveryReply`).
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m5_unchanged_cad_poll_gates_charge_timing_reuse_auth_pull_and_txclass() {
    let (mut a, sa) = boot_seed([0xD1; 32]);
    let (mut b, sb) = boot_seed([0xD2; 32]);
    exchange_beacons(&mut a, &sa, &mut b, &sb);
    let mut ca = pair_comp(&mut a, &sa, 0xD3);
    let mut cb = pair_comp(&mut b, &sb, 0xD4);
    let a_hex = hex_enc(&a.node_id());
    let b_hex = hex_enc(&b.node_id());

    let gc = comp_cmd(&mut a, &sa, &mut ca, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("pin {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("pin {a_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("group_add 0 {a_hex}")).contains("ok"));
    assert!(comp_cmd(&mut a, &sa, &mut ca, "region eu868_1").contains("ok"));
    let mut t = sa.now.get().max(sb.now.get()) + 3_700_000;
    sa.now.set(t);
    sb.now.set(t);
    a.poll();
    b.poll();
    let _ = take_tx(&sa);
    let _ = take_tx(&sb);

    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("dm_init {b_hex}")).contains("ok"));
    for _ in 0..30 {
        t += 500;
        sa.now.set(t);
        sb.now.set(t);
        a.poll();
        b.poll();
        for f in take_tx(&sa) {
            rf_rx(&mut b, &sb, &f);
        }
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
        if a.node.has_dm_session(&b.node_id())
            && b.node.has_dm_session(&a.node_id())
            && a.node.pending_reliable_dm_count() == 0
            && b.node.pending_reliable_dm_count() == 0
            && a.tx_queue.iter().all(|s| !s.used)
            && b.tx_queue.iter().all(|s| !s.used)
        {
            break;
        }
    }
    assert!(a.node.has_dm_session(&b.node_id()));
    assert!(b.node.has_dm_session(&a.node_id()));
    assert_eq!(a.node.pending_reliable_dm_count(), 0);

    // S5 + P3: real SenderKeyUnchanged DM must clear unanswered_reqs WITHOUT resetting attempts!
    let mut skd_buf = [0u8; LORA_MAX_FRAME_LEN];
    let n1 = b
        .node
        .build_sender_key_dist_dm(0, a.node_id(), 3, false, false, t, &mut skd_buf)
        .unwrap();
    rf_rx(&mut a, &sa, &skd_buf[..n1]); // installs B's key
    let _ = take_tx(&sa);
    t += 5_000;
    sa.now.set(t);
    sb.now.set(t);
    let now_s = (t / 1_000) as u32;
    a.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    skd_recovery_record_attempt(
        &mut a.skd_recovery_states,
        0,
        b.node_id(),
        now_s,
        true,
        1,
        1,
    );
    skd_recovery_record_attempt(
        &mut a.skd_recovery_states,
        0,
        b.node_id(),
        now_s + 80,
        true,
        1,
        2,
    );
    assert_eq!(a.skd_recovery_states[0].attempts, 2);
    assert_eq!(a.skd_recovery_states[0].unanswered_reqs, 2);
    let n2 = b
        .node
        .build_sender_key_dist_dm(0, a.node_id(), 3, false, false, t, &mut skd_buf)
        .unwrap();
    rf_rx(&mut a, &sa, &skd_buf[..n2]); // identical key -> RxEvent::SenderKeyUnchanged!
    assert_eq!(
        a.skd_recovery_states[0].unanswered_reqs, 0,
        "S5: SenderKeyUnchanged must clear unanswered_reqs"
    );
    assert_eq!(
        a.skd_recovery_states[0].attempts, 2,
        "P3: SenderKeyUnchanged must NOT reset attempts"
    );

    // R2 + K1 + TxClass: charged on transmit (NOT enqueue), preserved across CAD busy deferral!
    t += 3_700_000;
    sa.now.set(t);
    a.poll();
    let _ = take_tx(&sa);
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    assert_eq!(a.node.recovery_tx_airtime_ms(), 0);
    assert!(a.enqueue_tx_class(&[0x55u8; 100], t + 5_000, "SKD_REQ", TxClass::Recovery));
    assert_eq!(
        a.node.recovery_tx_airtime_ms(),
        0,
        "R2: recovery airtime must NOT be charged at enqueue time"
    );
    // Trigger CAD-busy deferral on first transmit attempt -> slot must keep TxClass::Recovery!
    sa.cad_busy_once.set(true);
    t += 5_000;
    sa.now.set(t);
    a.drain_tx_queue(t);
    assert_eq!(
        a.node.recovery_tx_airtime_ms(),
        0,
        "CAD-deferred recovery frame must not be charged before TX succeeds"
    );
    let deferred = a
        .tx_queue
        .iter()
        .find(|s| s.used && s.tag == "SKD_REQ")
        .expect("CAD-busy frame must be re-queued");
    assert_eq!(
        deferred.tx_class,
        TxClass::Recovery,
        "K1: CAD re-queue must preserve TxClass::Recovery"
    );
    let due = deferred.send_at_ms;
    t = due + 10;
    sa.now.set(t);
    a.drain_tx_queue(t);
    let _ = take_tx(&sa);
    assert!(
        a.node.recovery_tx_airtime_ms() > 0,
        "K1/R2: recovery frame must charge recovery_tx_airtime_ms upon actual RF TX"
    );

    // Combined TxClass check: Local, Relay, Bridge, Recovery, RecoveryReply are distinct.
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    for (tag, cls) in [
        ("LOCAL", TxClass::Local),
        ("RELAY", TxClass::Relay),
        ("BRIDGE", TxClass::Bridge),
        ("SKD_REQ", TxClass::Recovery),
        ("SKD_DM", TxClass::RecoveryReply),
    ] {
        assert!(a.enqueue_tx_class(&[0x42u8; 60], t + 10_000, tag, cls));
    }
    assert!(
        !TxClass::Bridge.is_local() && !TxClass::Relay.is_local(),
        "TxClass::Bridge and TxClass::Relay must NOT steal reserved local TX slots"
    );
    assert!(
        TxClass::Local.is_local()
            && TxClass::Recovery.is_local()
            && TxClass::RecoveryReply.is_local()
    );
    assert!(a
        .tx_queue
        .iter()
        .any(|s| s.used && s.tx_class == TxClass::Bridge && !s.tx_class.is_local()));
    assert!(a
        .tx_queue
        .iter()
        .any(|s| s.used && s.tx_class == TxClass::RecoveryReply));
    assert!(a
        .tx_queue
        .iter()
        .any(|s| s.used && s.tx_class == TxClass::Relay && !s.tx_class.is_local()));
    a.tx_queue.iter_mut().for_each(|s| s.used = false);

    // K6: recovery DM_HS_MSG1 must be charged to recovery_tx_airtime_ms!
    t += 3_700_000;
    sa.now.set(t);
    a.poll();
    let _ = take_tx(&sa);
    assert_eq!(a.node.recovery_tx_airtime_ms(), 0);
    a.pending_hs = None;
    a.pending_recovery_hs = None;
    assert_eq!(
        a.initiate_dm_to_via_inner(b.node_id(), t, false, true),
        HsStartResult::Sent
    );
    a.drain_tx_queue(t);
    let _ = take_tx(&sa);
    assert!(
        a.node.recovery_tx_airtime_ms() > 0,
        "K6: recovery DM_HS_MSG1 must be charged to recovery_tx_airtime_ms"
    );

    // R9 + K3 + K4: fill recovery counter past 50% EU 1% cap (18_000 ms) ->
    // (a) R9: already-queued TxClass::Recovery frame must NOT transmit in drain_tx_queue;
    // (b) K3: pending SKD_REQ must NOT burn an attempt in poll_skd_recovery;
    // (c) K4: pending recovery Msg1 must NOT burn an attempt in poll_skd_recovery.
    assert!(a.enqueue_tx_class(&[0x77u8; 105], t + 1_000, "SKD_REQ", TxClass::Recovery));
    for _ in 0..28 {
        if !a.node.can_transmit_recovery_airtime(105) {
            break;
        }
        a.node.record_recovery_tx_airtime(160);
    }
    assert!(
        !a.node.can_transmit_recovery_airtime(105),
        "P4/R12: recovery sub-cap must trip at 50% (18_000 ms), not 100% or overall-only"
    );
    let _ = take_tx(&sa);
    t += 1_000;
    sa.now.set(t);
    a.drain_tx_queue(t);
    assert!(
        take_tx(&sa).is_empty(),
        "R9: drain_tx_queue must block recovery frame once 50% recovery sub-cap is full"
    );

    // K3: live DM session, poll_skd_recovery must NOT burn attempt when recovery cap is full.
    assert!(
        a.node.has_dm_session(&b.node_id()),
        "K3 precondition: live DM session with B"
    );
    a.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    a.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    a.last_skd_recovery_tx_ms = 0;
    a.pending_skd_recovery[0] = PendingSkdRecovery {
        used: true,
        group_idx: 0,
        via_ble: false,
        hs_started: false,
        hs_established: false,
        peer_id: b.node_id(),
        trigger_epoch: 1,
        trigger_seq: 10,
        next_action_ms: t,
        expires_ms: t + 120_000,
    };
    a.poll_skd_recovery(t);
    assert!(
        a.skd_recovery_states
            .iter()
            .all(|e| !e.used || e.attempts == 0),
        "K3: SKD_REQ skipped for recovery duty cap must NOT burn an attempt"
    );

    // R10: SenderKeyRequested pre-build reply budget gate must refuse building/queueing a
    // reliable reply when recovery/reply sub-budget is full (zero reliable slot & zero queue).
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    skd_req_reply_reset_group(&mut a.skd_req_reply_rates, 0);
    assert_eq!(a.node.pending_reliable_dm_count(), 0);
    let mut req_buf = [0u8; LORA_MAX_FRAME_LEN];
    let rn = b
        .node
        .build_sender_key_req_dm(0, a.node_id(), 3, false, t, &mut req_buf)
        .unwrap();
    rf_rx(&mut a, &sa, &req_buf[..rn]);
    assert_eq!(
        a.node.pending_reliable_dm_count(),
        0,
        "R10: reply budget gate must prevent building/tracking reliable reply when cap is full"
    );
    assert!(
        a.tx_queue.iter().all(|s| !s.used || s.tag != "SKD_DM"),
        "R10: reply budget gate must not enqueue SKD_DM when cap is full"
    );

    // K4: dead/missing DM session, poll_skd_recovery must NOT burn attempt when recovery cap is full.
    a.pending_recovery_hs = None;
    a.pending_hs = None;
    a.node.remove_dm_session(&b.node_id());
    a.poll_skd_recovery(t + 2_000);
    assert!(
        a.skd_recovery_states
            .iter()
            .all(|e| !e.used || e.attempts == 0),
        "K4: recovery Msg1 skipped for recovery duty cap must NOT burn an attempt"
    );

    // R8: same-peer reuse — owner pending_hs to B (< 25 s) is reused by recovery without
    // sending a second Msg1 AND without burning a recovery attempt!
    t += 3_700_000;
    sa.now.set(t);
    a.poll();
    let _ = take_tx(&sa);
    a.tx_queue.iter_mut().for_each(|s| s.used = false);
    a.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    a.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    a.pending_hs = None;
    a.pending_recovery_hs = None;
    assert!(a.initiate_dm_to(b.node_id(), t));
    a.drain_tx_queue(t);
    assert_eq!(take_tx(&sa).len(), 1);
    a.pending_skd_recovery[0] = PendingSkdRecovery {
        used: true,
        group_idx: 0,
        via_ble: false,
        hs_started: false,
        hs_established: false,
        peer_id: b.node_id(),
        trigger_epoch: 1,
        trigger_seq: 20,
        next_action_ms: t + 2_000,
        expires_ms: t + 120_000,
    };
    t += 2_000;
    sa.now.set(t);
    a.poll_skd_recovery(t);
    a.drain_tx_queue(t);
    assert!(
        a.pending_recovery_hs.is_none(),
        "R8: recovery must reuse fresh owner pending_hs instead of opening a second slot"
    );
    assert!(
        take_tx(&sa).is_empty(),
        "R8: reusing owner pending_hs must emit zero duplicate Msg1 frames"
    );
    assert!(a.pending_skd_recovery[0].hs_started);
    assert!(
        a.skd_recovery_states
            .iter()
            .all(|e| !e.used || e.attempts == 0),
        "reused handshake must NOT burn a recovery attempt"
    );

    // Re-establish DM so we can test K5 + R11 + once-per-rearm rate limit with real authenticated DMs!
    a.pending_hs = None;
    a.pending_recovery_hs = None;
    assert!(comp_cmd(&mut a, &sa, &mut ca, &std::format!("dm_init {b_hex}")).contains("ok"));
    for _ in 0..10 {
        t += 500;
        sa.now.set(t);
        sb.now.set(t);
        a.poll();
        b.poll();
        for f in take_tx(&sa) {
            rf_rx(&mut b, &sb, &f);
        }
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert!(a.node.has_dm_session(&b.node_id()));

    // K5: authenticated DM before stop (attempts = 2 < 5) must NOT pull next_allowed_s in!
    let now_s2 = (t / 1_000) as u32;
    a.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    a.skd_recovery_states[0] = SkdRecoveryState {
        used: true,
        group_idx: 0,
        attempts: 2,
        unanswered_reqs: 1,
        ever_synced: true,
        stop_rearms: 0,
        peer_id: b.node_id(),
        next_allowed_s: now_s2 + 300,
        last_pull_s: 0,
        last_attempt_s: now_s2.saturating_sub(10),
        last_trigger_epoch: 1,
        last_trigger_seq: 1,
    };
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("dm {a_hex} pre-stop")).contains("ok"));
    for _ in 0..4 {
        t += 250;
        sa.now.set(t);
        sb.now.set(t);
        b.poll();
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert_eq!(a.skd_recovery_states[0].unanswered_reqs, 0);
    assert_eq!(
        a.skd_recovery_states[0].next_allowed_s,
        now_s2 + 300,
        "K5: auth traffic BEFORE stop must NOT shorten ordinary exponential backoff"
    );

    // R11 + once-per-stop-period pull-in: stopped peer (attempts = 5, stop_rearms = 3, +14400 s)
    // gets pulled in to <= now_s + 65 s on first auth DM WITHOUT resetting stop_rearms, and a
    // second DM before the stop period elapses does NOT pull it in again!
    let now_s3 = (t / 1_000) as u32;
    a.skd_recovery_states[0].attempts = SKD_RECOVERY_MAX_ATTEMPTS;
    a.skd_recovery_states[0].stop_rearms = 3;
    a.skd_recovery_states[0].last_pull_s = 0;
    a.skd_recovery_states[0].next_allowed_s = now_s3 + 14_400;
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("dm {a_hex} wake-once")).contains("ok"));
    for _ in 0..4 {
        t += 250;
        sa.now.set(t);
        sb.now.set(t);
        b.poll();
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert_eq!(
        a.skd_recovery_states[0].stop_rearms, 3,
        "Must-Fix #1: pull-in must NOT reset stop_rearms"
    );
    assert!(
        a.skd_recovery_states[0].last_pull_s > 0,
        "PL1: pull-in must record last_pull_s"
    );
    assert!(
        a.skd_recovery_states[0].next_allowed_s <= (t / 1_000) as u32 + SKD_RECOVERY_MIN_SPACING_S,
        "R11: stopped re-arm must be pulled in to now + 65 s on auth traffic"
    );
    // Even after a stopped attempt executes, last_pull_s stays set so a second DM during the
    // stop period does NOT pull next_allowed_s in again!
    let pushed = (t / 1_000) as u32 + 14_400;
    a.skd_recovery_states[0].next_allowed_s = pushed;
    assert!(comp_cmd(&mut b, &sb, &mut cb, &std::format!("dm {a_hex} spam-dm")).contains("ok"));
    for _ in 0..4 {
        t += 250;
        sa.now.set(t);
        sb.now.set(t);
        b.poll();
        for f in take_tx(&sb) {
            rf_rx(&mut a, &sa, &f);
        }
    }
    assert_eq!(
        a.skd_recovery_states[0].next_allowed_s, pushed,
        "removed member spamming DMs must only pull re-arm once per stop period"
    );
    // Genuine sync clears last_pull_s (kills PL2).
    skd_recovery_on_synced(&mut a.skd_recovery_states, 0, b.node_id());
    assert_eq!(
        a.skd_recovery_states[0].last_pull_s, 0,
        "PL2: genuine sync must clear last_pull_s"
    );
}

/// Pins reliable `SenderKeyReq` replies under packet loss (Must-Fix #1), AND 6 hostile insider
/// requesters on EU 1% staying under the 35% reply cap so victim's own recovery heals promptly
/// and 12/12 owner texts succeed (Should-Fix #1, kills P4/R12/R1).
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m6_reliable_lossy_replies_and_six_insiders_preserve_own_recovery_and_owner_texts() {
    let (mut victim, sv) = boot_seed([0xE0; 32]);
    let (mut sender, ss) = boot_seed([0xE1; 32]);
    let mut insiders: Vec<(A, Rc<Sh>)> = (0u8..6).map(|i| boot_seed([0xE2 + i; 32])).collect();
    exchange_beacons(&mut victim, &sv, &mut sender, &ss);
    for (ins, si) in &mut insiders {
        exchange_beacons(&mut victim, &sv, ins, si);
    }

    let mut cv = pair_comp(&mut victim, &sv, 0xF0);
    let mut cs = pair_comp(&mut sender, &ss, 0xF1);
    let v_hex = hex_enc(&victim.node_id());
    let s_hex = hex_enc(&sender.node_id());

    let gc = comp_cmd(&mut victim, &sv, &mut cv, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(comp_cmd(&mut sender, &ss, &mut cs, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("pin {s_hex}")).contains("ok"));
    assert!(comp_cmd(&mut sender, &ss, &mut cs, &std::format!("pin {v_hex}")).contains("ok"));
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("group_add 0 {s_hex}")
    )
    .contains("ok"));
    assert!(comp_cmd(
        &mut sender,
        &ss,
        &mut cs,
        &std::format!("group_add 0 {v_hex}")
    )
    .contains("ok"));

    let mut ins_comps = Vec::new();
    for (i, (ins, si)) in insiders.iter_mut().enumerate() {
        let mut ci = pair_comp(ins, si, 0xF2 + i as u8);
        let i_hex = hex_enc(&ins.node_id());
        assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("pin {i_hex}")).contains("ok"));
        assert!(comp_cmd(ins, si, &mut ci, &std::format!("pin {v_hex}")).contains("ok"));
        assert!(comp_cmd(ins, si, &mut ci, &std::format!("group_join {gid}")).contains("ok"));
        assert!(comp_cmd(
            &mut victim,
            &sv,
            &mut cv,
            &std::format!("group_add 0 {i_hex}")
        )
        .contains("ok"));
        assert!(comp_cmd(ins, si, &mut ci, &std::format!("group_add 0 {v_hex}")).contains("ok"));
        ins_comps.push(ci);
    }

    // Establish DM sessions between victim and sender + all 6 insiders (delivering SKDs & ACKs).
    let mut t = sv.now.get().max(ss.now.get()) + 1_000;
    sv.now.set(t);
    ss.now.set(t);
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("dm_init {s_hex}")).contains("ok"));
    for _ in 0..40 {
        t += 500;
        sv.now.set(t);
        ss.now.set(t);
        victim.poll();
        sender.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut sender, &ss, &f);
        }
        for f in take_tx(&ss) {
            rf_rx(&mut victim, &sv, &f);
        }
        if victim.node.has_dm_session(&sender.node_id())
            && sender.node.has_dm_session(&victim.node_id())
            && victim.node.pending_reliable_dm_count() == 0
            && sender.node.pending_reliable_dm_count() == 0
            && victim.tx_queue.is_empty()
            && sender.tx_queue.is_empty()
        {
            break;
        }
    }
    assert!(victim.node.has_dm_session(&sender.node_id()));
    assert!(sender.node.has_dm_session(&victim.node_id()));
    assert_eq!(victim.node.pending_reliable_dm_count(), 0);
    assert_eq!(sender.node.pending_reliable_dm_count(), 0);
    for (i, (ins, si)) in insiders.iter_mut().enumerate() {
        let i_hex = hex_enc(&ins.node_id());
        sv.now.set(t);
        si.now.set(t);
        assert!(
            comp_cmd(&mut victim, &sv, &mut cv, &std::format!("dm_init {i_hex}")).contains("ok")
        );
        for _ in 0..40 {
            t += 500;
            sv.now.set(t);
            si.now.set(t);
            victim.poll();
            ins.poll();
            for f in take_tx(&sv) {
                rf_rx(ins, si, &f);
            }
            for f in take_tx(si) {
                rf_rx(&mut victim, &sv, &f);
            }
            if victim.node.has_dm_session(&ins.node_id())
                && ins.node.has_dm_session(&victim.node_id())
                && victim.node.pending_reliable_dm_count() == 0
                && ins.node.pending_reliable_dm_count() == 0
                && victim.tx_queue.is_empty()
                && ins.tx_queue.is_empty()
            {
                break;
            }
        }
        assert!(victim.node.has_dm_session(&ins.node_id()), "insider {i} DM");
        assert!(
            ins.node.has_dm_session(&victim.node_id()),
            "insider {i} rev DM"
        );
    }

    // Switch victim to EU 1% (`eu868_1`: 36_000 ms/h) and flush rolling window after formation.
    assert!(comp_cmd(&mut victim, &sv, &mut cv, "region eu868_1").contains("ok"));
    t += 3_700_000;
    sv.now.set(t);
    ss.now.set(t);
    victim.poll();
    sender.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&ss);
    assert!(victim.node.duty_cycle().total_tx_ms() <= 2_000);

    // Part A (Must-Fix #1): Lossy reliable SenderKeyReq reply — rotate victim's key directly
    // (simulating sender missed the push), then sender requests victim's key; drop victim's first
    // 2 SKD reply transmissions, deliver only attempt #3 -> sender MUST still install victim's key!
    assert!(victim.node.rotate_own_sender_key(0, [0x99u8; 32]).is_ok());
    skd_req_reply_reset_group(&mut victim.skd_req_reply_rates, 0);
    t += 5_000;
    sv.now.set(t);
    ss.now.set(t);
    assert!(
        sender.node.group(0).is_some(),
        "sender missing group 0; out={}",
        ss.out.borrow()
    );
    assert!(
        sender.node.has_dm_session(&victim.node_id()),
        "sender lost DM session with victim; out={}",
        ss.out.borrow()
    );
    let mut req_buf = [0u8; LORA_MAX_FRAME_LEN];
    let rn = sender
        .node
        .build_sender_key_req_dm(0, victim.node_id(), 3, false, t, &mut req_buf)
        .unwrap();
    rf_rx(&mut victim, &sv, &req_buf[..rn]);
    let mut reply_attempts_seen = 0usize;
    ss.out.borrow_mut().clear();
    for _ in 0..160 {
        t += 1_000;
        sv.now.set(t);
        ss.now.set(t);
        victim.poll();
        sender.poll();
        for f in take_tx(&sv) {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
            {
                reply_attempts_seen += 1;
                if reply_attempts_seen == 3 {
                    rf_rx(&mut sender, &ss, &f);
                }
            }
        }
        for f in take_tx(&ss) {
            rf_rx(&mut victim, &sv, &f);
        }
    }
    assert!(
        reply_attempts_seen >= 3,
        "SenderKeyReq reply must be reliable (3 attempts when first 2 lost), saw {reply_attempts_seen}; victim_out={}",
        sv.out.borrow()
    );
    assert!(
        ss.out.borrow().contains("[KESTREL SKD_RX]"),
        "attempt #3 of reliable SenderKeyReq reply must heal sender on lossy link"
    );
    assert_eq!(
        victim.node.pending_reliable_dm_count(),
        0,
        "victim's reliable SKD reply must be ACKed and cleared after attempt #3"
    );

    // Part B (Should-Fix #1): Reset rolling window; 6 insiders flood SenderKeyReq every 61 s on
    // EU 1% while genuine `sender` rekeys (victim misses SKD) and texts every 120 s, and victim
    // sends 12 owner group texts over the hour.
    t += 3_700_000;
    sv.now.set(t);
    ss.now.set(t);
    victim.poll();
    sender.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&ss);

    assert!(sender.node.rotate_own_sender_key(0, [0x77u8; 32]).is_ok());
    skd_req_reply_reset_group(&mut sender.skd_req_reply_rates, 0);
    sv.now.set(t);
    sv.out.borrow_mut().clear();

    let v_id = victim.node_id();
    let mut healed_at_s: Option<u64> = None;
    let mut own_texts = 0usize;
    let mut peak_reply_ms = 0u32;
    let start_t = t;
    for min in 0..60u64 {
        // All 6 insiders hammer victim with fresh SenderKeyReqs every minute!
        for (i, (ins, si)) in insiders.iter_mut().enumerate() {
            si.now.set(t);
            let mut rb = [0u8; LORA_MAX_FRAME_LEN];
            let n = ins
                .node
                .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
                .unwrap_or_else(|e| panic!("insider {i} min {min} req failed: {e:?}"));
            rf_rx(&mut victim, &sv, &rb[..n]);
        }
        // Genuine sender texts every 2 minutes starting at min 5 (after insiders saturate reply cap).
        if min >= 5 && min % 2 == 1 {
            ss.now.set(t);
            sender.select_peer_by_index(None);
            sender.send_group_text("genuine-sender");
        }
        // Victim sends 12 owner group texts (every 5 minutes).
        if min % 5 == 4 {
            victim.select_peer_by_index(None);
            victim.send_group_text("owner-priority");
        }
        for _ in 0..60 {
            t += 1_000;
            sv.now.set(t);
            ss.now.set(t);
            victim.poll();
            sender.poll();
            for f in take_tx(&sv) {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::GroupData && h.src_id == v_id {
                        own_texts += 1;
                    } else if h.dst_tag
                        == [
                            sender.node_id()[0],
                            sender.node_id()[1],
                            sender.node_id()[2],
                            sender.node_id()[3],
                        ]
                    {
                        rf_rx(&mut sender, &ss, &f);
                    }
                }
            }
            for f in take_tx(&ss) {
                rf_rx(&mut victim, &sv, &f);
            }
            if healed_at_s.is_none() && sv.out.borrow().contains("[KESTREL GROUP_RX]") {
                healed_at_s = Some((t - start_t) / 1_000);
            }
        }
        peak_reply_ms = peak_reply_ms.max(victim.node.recovery_reply_tx_airtime_ms());
        assert!(
            victim.node.recovery_reply_tx_airtime_ms() <= 12_600,
            "responder replies exceeded 35% EU 1% cap at min {min}: {} ms",
            victim.node.recovery_reply_tx_airtime_ms()
        );
        assert!(
            victim.node.recovery_tx_airtime_ms() <= 18_000,
            "total recovery exceeded 50% EU 1% cap at min {min}: {} ms",
            victim.node.recovery_tx_airtime_ms()
        );
        assert!(
            victim.node.duty_cycle().total_tx_ms() <= 36_000,
            "total EU 1% duty exceeded at min {min}: {} ms",
            victim.node.duty_cycle().total_tx_ms()
        );
    }
    assert!(
        peak_reply_ms >= 10_000,
        "6 insiders must actually saturate responder reply cap (peak {peak_reply_ms} ms)"
    );
    assert!(
        sv.out.borrow().contains("duty_cycle_recovery_reply_cap"),
        "6 insiders must trip the 35% responder reply cap"
    );
    assert!(
        healed_at_s.is_some_and(|s| s <= 600),
        "victim's own recovery must heal promptly (<= 10 min from start, i.e. <= 5 min from sender's min-5 text) under 6-insider storm; healed_at_s={healed_at_s:?}"
    );
    assert_eq!(
        own_texts, 12,
        "victim must transmit 12/12 own owner group texts under 6-insider EU 1% storm"
    );
    // Exhausted is_recovery_reply slots to non-ACKing insiders must drop silently without
    // triggering responder-side KC-04 session teardown.
    for (i, (ins, _)) in insiders.iter().enumerate() {
        assert!(
            victim.node.has_dm_session(&ins.node_id()),
            "hostile non-ACKing insider {i} must not trigger responder-side KC-04 DM teardown"
        );
    }
}

/// Comprehensive PR #6 backstop covering Must-Fix #1 (`E6F-ALT`, removed-member 6h DM spam bound,
/// `SK6F-COMBO`), Should-Fix #1 (single non-ACKing insider single-shot downgrade & ACK recovery),
/// `TxClass` per-frame-kind assertions (`T2`–`T11`, `D2`–`D3`), `H2` reused-HS liveness, `ES1`
/// `ever_synced` seeding, and `RK1` admin `RotateKeys` reply-backoff reset.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m7_alt_removed_single_shot_combo_txclass_seeding_and_rotatekeys() {
    use kestrel_node::admin::{encode_admin_command, AdminCommand, AuthorizedAdminAction};

    let (mut victim, sv) = boot_seed([0xD0; 32]);
    let (mut alt, sa) = boot_seed([0xD1; 32]);
    let (mut honest, sh) = boot_seed([0xD2; 32]);
    exchange_beacons(&mut victim, &sv, &mut alt, &sa);
    exchange_beacons(&mut victim, &sv, &mut honest, &sh);

    let mut cv = pair_comp(&mut victim, &sv, 0xA0);
    let mut ca = pair_comp(&mut alt, &sa, 0xA1);
    let mut ch = pair_comp(&mut honest, &sh, 0xA2);
    let v_hex = hex_enc(&victim.node_id());
    let a_hex = hex_enc(&alt.node_id());
    let h_hex = hex_enc(&honest.node_id());

    let gc = comp_cmd(&mut victim, &sv, &mut cv, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("pin {a_hex}")).contains("ok"));
    assert!(comp_cmd(&mut alt, &sa, &mut ca, &std::format!("pin {v_hex}")).contains("ok"));
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("pin {h_hex}")).contains("ok"));
    assert!(comp_cmd(&mut honest, &sh, &mut ch, &std::format!("pin {v_hex}")).contains("ok"));
    assert!(comp_cmd(&mut alt, &sa, &mut ca, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut honest, &sh, &mut ch, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("group_add 0 {a_hex}")
    )
    .contains("ok"));
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("group_add 0 {h_hex}")
    )
    .contains("ok"));
    assert!(comp_cmd(&mut alt, &sa, &mut ca, &std::format!("group_add 0 {v_hex}")).contains("ok"));
    assert!(comp_cmd(
        &mut honest,
        &sh,
        &mut ch,
        &std::format!("group_add 0 {v_hex}")
    )
    .contains("ok"));

    let mut t = sv.now.get().max(sa.now.get()).max(sh.now.get()) + 1_000;
    for (peer, sp, p_hex) in [(&mut alt, &sa, &a_hex), (&mut honest, &sh, &h_hex)] {
        sv.now.set(t);
        sp.now.set(t);
        assert!(
            comp_cmd(&mut victim, &sv, &mut cv, &std::format!("dm_init {p_hex}")).contains("ok")
        );
        for _ in 0..40 {
            t += 500;
            sv.now.set(t);
            sp.now.set(t);
            victim.poll();
            peer.poll();
            for f in take_tx(&sv) {
                rf_rx(peer, sp, &f);
            }
            for f in take_tx(sp) {
                rf_rx(&mut victim, &sv, &f);
            }
            if victim.node.has_dm_session(&peer.node_id())
                && peer.node.has_dm_session(&victim.node_id())
                && victim.node.pending_reliable_dm_count() == 0
                && peer.node.pending_reliable_dm_count() == 0
                && victim.tx_queue.iter().all(|s| !s.used)
                && peer.tx_queue.iter().all(|s| !s.used)
            {
                break;
            }
        }
        assert!(victim.node.has_dm_session(&peer.node_id()));
        assert!(peer.node.has_dm_session(&victim.node_id()));
    }

    // --- 1. Exact TxClass matrix (kills T2, T3, T4, T5, T5b, T6, T7, T8, T10, T11, D2, D3) ---
    assert!(comp_cmd(&mut victim, &sv, &mut cv, "region eu868_1").contains("ok"));
    t += 3_700_000;
    sv.now.set(t);
    sa.now.set(t);
    sh.now.set(t);
    victim.poll();
    alt.poll();
    honest.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sa);
    let _ = take_tx(&sh);

    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    // T3/T5/T5b: send_skd_req_for_group must enqueue strictly TxClass::Recovery!
    assert!(victim.send_skd_req_for_group(0, alt.node_id(), t + 10_000, false));
    let req_slot = victim
        .tx_queue
        .iter()
        .find(|s| s.used && s.tag == "SKD_REQ")
        .expect("SKD_REQ queued");
    assert_eq!(
        req_slot.tx_class,
        TxClass::Recovery,
        "T3/T5/T5b: SKD_REQ must have TxClass::Recovery"
    );
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);

    // T4/T6: recovery initiate_dm_to_via_inner must enqueue strictly TxClass::Recovery!
    victim.pending_hs = None;
    victim.pending_recovery_hs = None;
    assert_eq!(
        victim.initiate_dm_to_via_inner(alt.node_id(), t, false, true),
        HsStartResult::Sent
    );
    let hs_slot = victim
        .tx_queue
        .iter()
        .find(|s| s.used && s.tag == "DM_HS_MSG1")
        .expect("recovery Msg1 queued");
    assert_eq!(
        hs_slot.tx_class,
        TxClass::Recovery,
        "T4/T6: recovery DM_HS_MSG1 must have TxClass::Recovery"
    );
    victim.pending_recovery_hs = None;
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);

    // T2/D2/D3: send_skd_for_group_opts(..., true) must enqueue TxClass::RecoveryReply AND tag
    // the reliable DM slot `is_recovery_reply = true` (verifiable via poll_reliable_dm_retry)!
    assert!(victim.send_skd_for_group_opts(0, alt.node_id(), t + 10_000, false, true));
    let rep_slot = victim
        .tx_queue
        .iter()
        .find(|s| s.used && s.tag == "SKD_DM")
        .expect("recovery reply SKD_DM queued");
    assert_eq!(
        rep_slot.tx_class,
        TxClass::RecoveryReply,
        "T2: SKD_REQ reply must have TxClass::RecoveryReply"
    );
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    let mut rbuf = [0u8; LORA_MAX_FRAME_LEN];
    let retry_meta = victim
        .node
        .poll_reliable_dm_retry(t + 60_000, &mut rbuf)
        .expect("D2/D3: reliable recovery reply must be tracked");
    assert!(
        retry_meta.is_recovery_reply,
        "D2/D3: reliable recovery reply slot must carry is_recovery_reply = true"
    );
    // Re-queue a fresh reliable reply, let `poll()` emit retry into tx_queue, check T7 & T8 & T10 & T11!
    let _ = victim.node.poll_reliable_dm_retry(t + 180_000, &mut rbuf);
    let _ = victim.node.poll_reliable_dm_exhausted_detailed(t + 360_000);
    skd_req_reply_reset_group(&mut victim.skd_req_reply_rates, 0);
    assert!(victim.send_skd_for_group_opts(0, alt.node_id(), t, false, true));
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    t += 45_000;
    sv.now.set(t);
    // Run poll_reliable_dm_retry path inside poll() before drain_tx_queue can transmit:
    // Verify retry gets TxClass::RecoveryReply (T7) by metering recovery_reply_tx_airtime_ms!
    let before_rep = victim.node.recovery_reply_tx_airtime_ms();
    victim.poll();
    let _ = take_tx(&sv);
    assert!(
        victim.node.recovery_reply_tx_airtime_ms() > before_rep,
        "T7: reliable reply retry must be billed to recovery_reply_tx_airtime_ms"
    );
    // Fill ONLY reply cap (35% = 12_600 ms) while recovery total stays < 50% (18_000 ms) ->
    // T11: SenderKeyRequested pre-build gate must refuse (even though can_transmit_recovery is true)!
    // T8: poll_reliable_dm_retry must refuse queueing attempt #3!
    // T10: drain_tx_queue must refuse already-queued TxClass::RecoveryReply!
    for _ in 0..20 {
        if !victim.node.can_transmit_recovery_reply_airtime(160) {
            break;
        }
        victim.node.record_recovery_reply_tx_airtime(160);
    }
    assert!(
        !victim.node.can_transmit_recovery_reply_airtime(160)
            && victim.node.can_transmit_recovery_airtime(160),
        "precondition: reply cap full (35%) while total recovery (< 50%) still open"
    );
    // T8: attempt #3 due now must NOT be enqueued when reply cap is full!
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    let _ = take_tx(&sv);
    t += 90_000;
    sv.now.set(t);
    victim.poll();
    assert!(
        take_tx(&sv).is_empty(),
        "T8: reply retry must be gated by recovery_reply cap"
    );
    // Exhaust the reply slot cleanly and reset reply cooldown so T11 tests pre-build gate cleanly.
    t += 120_000;
    sv.now.set(t);
    victim.poll();
    assert_eq!(victim.node.pending_reliable_dm_count(), 0);
    skd_req_reply_reset_group(&mut victim.skd_req_reply_rates, 0);
    let mut rq = [0u8; LORA_MAX_FRAME_LEN];
    let rqn = alt
        .node
        .build_sender_key_req_dm(0, victim.node_id(), 3, false, t, &mut rq)
        .unwrap();
    rf_rx(&mut victim, &sv, &rq[..rqn]);
    assert_eq!(
        victim.node.pending_reliable_dm_count(),
        0,
        "T11: SenderKeyRequested pre-build gate must check reply 35% cap, not 50% recovery cap"
    );
    // T10: already-queued TxClass::RecoveryReply must be blocked in drain_tx_queue!
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    assert!(victim.enqueue_tx_class(&[0x33u8; 160], t, "SKD_DM", TxClass::RecoveryReply));
    let _ = take_tx(&sv);
    victim.drain_tx_queue(t);
    assert!(
        take_tx(&sv).is_empty(),
        "T10: drain_tx_queue must block TxClass::RecoveryReply when reply 35% cap is full"
    );

    // --- 2. H2 (reused owner HS liveness) & ES1 (ever_synced seeding from known_member_chain) ---
    t += 3_700_000;
    sv.now.set(t);
    sa.now.set(t);
    victim.poll();
    alt.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sa);
    // H2: pending_skd_recovery with hs_started=true and ONLY pending_hs holding peer_id must stay alive!
    victim.pending_recovery_hs = None;
    assert_eq!(
        victim.initiate_dm_to_via_inner(honest.node_id(), t, false, false),
        HsStartResult::Sent
    );
    victim.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    victim.pending_skd_recovery[0] = PendingSkdRecovery {
        used: true,
        group_idx: 0,
        via_ble: false,
        hs_started: true,
        hs_established: false,
        peer_id: honest.node_id(),
        trigger_epoch: 1,
        trigger_seq: 50,
        next_action_ms: t,
        expires_ms: t + 120_000,
    };
    victim.last_skd_recovery_tx_ms = 0;
    victim.poll_skd_recovery(t + 5_000);
    assert!(
        victim.pending_skd_recovery[0].used,
        "H2: reused owner pending_hs must keep hs_started recovery item alive"
    );
    victim.pending_hs = None;
    victim.pending_skd_recovery[0] = PendingSkdRecovery::empty();
    let _ = take_tx(&sv);

    // ES1: fresh recovery state for a member with an existing sender chain must seed ever_synced=true!
    victim.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    victim.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    victim.last_skd_recovery_tx_ms = 0;
    assert!(victim
        .node
        .group(0)
        .is_some_and(|g| g.has_sender_chain(alt.node_id())));
    victim.pending_skd_recovery[0] = PendingSkdRecovery {
        used: true,
        group_idx: 0,
        via_ble: false,
        hs_started: false,
        hs_established: false,
        peer_id: alt.node_id(),
        trigger_epoch: 1,
        trigger_seq: 99,
        next_action_ms: t,
        expires_ms: t + 120_000,
    };
    victim.poll_skd_recovery(t + 5_000);
    assert!(
        victim.skd_recovery_states[0].used && victim.skd_recovery_states[0].ever_synced,
        "ES1: first recovery attempt for known member with existing chain must seed ever_synced=true"
    );
    let _ = take_tx(&sv);

    // --- 3. RK1: AuthorizedAdminAction::RotateKeys resets reply streak & unacked_reply ---
    skd_req_reply_record(
        &mut victim.skd_req_reply_rates,
        0,
        alt.node_id(),
        (t / 1_000) as u32,
    );
    skd_req_reply_record(
        &mut victim.skd_req_reply_rates,
        0,
        alt.node_id(),
        (t / 1_000) as u32 + 10,
    );
    skd_reply_ledger_mark_unacked(
        &mut victim.skd_reply_ledgers,
        alt.node_id(),
        (t / 1_000) as u32,
    );
    assert!(skd_reply_ledger_is_unacked(
        &victim.skd_reply_ledgers,
        alt.node_id(),
        (t / 1_000) as u32
    ));
    assert!(victim
        .admin_gate
        .add_admin_pubkey(*honest.node.identity().ed_pub(), false)
        .is_ok());
    let mut admin_cbor = [0u8; 96];
    let n_ch = encode_admin_command(AdminCommand::RequestChallenge, &mut admin_cbor).unwrap();
    let dm_evt = RxEvent::DmDelivered {
        src_id: honest.node_id(),
        plaintext_len: n_ch,
    };
    let mut h_str = [0u8; 16];
    encode_hex_8(&honest.node_id(), &mut h_str);
    let h_s = core::str::from_utf8(&h_str).unwrap();
    let Ok(AuthorizedAdminAction::ChallengeIssued { challenge, .. }) =
        victim.admin_gate.authorize_rx(
            &dm_evt,
            &admin_cbor[..n_ch],
            victim.node.keystore(),
            &mut victim.rng,
            t,
        )
    else {
        panic!("admin challenge must be issued");
    };
    let n_rot =
        encode_admin_command(AdminCommand::RotateKeys { challenge }, &mut admin_cbor).unwrap();
    let dm_evt2 = RxEvent::DmDelivered {
        src_id: honest.node_id(),
        plaintext_len: n_rot,
    };
    victim.handle_admin_dm(&dm_evt2, &admin_cbor[..n_rot], h_s, 0, -70, 7.0, t + 1_000);
    assert!(
        victim
            .skd_req_reply_rates
            .iter()
            .all(|e| !e.used || e.group_idx != 0 || e.streak == 0),
        "RK1: AuthorizedAdminAction::RotateKeys must reset reply streak"
    );
    assert!(
        !skd_reply_ledger_is_unacked(
            &victim.skd_reply_ledgers,
            alt.node_id(),
            (t / 1_000) as u32 + 1
        ),
        "RK1: AuthorizedAdminAction::RotateKeys must clear unacked_reply"
    );
    // Deliver RotateKeys SKDs & ACKs cleanly before starting Section 4.
    for _ in 0..30 {
        t += 500;
        sv.now.set(t);
        sa.now.set(t);
        sh.now.set(t);
        victim.poll();
        alt.poll();
        honest.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut alt, &sa, &f);
            rf_rx(&mut honest, &sh, &f);
        }
        for f in take_tx(&sa) {
            rf_rx(&mut victim, &sv, &f);
        }
        for f in take_tx(&sh) {
            rf_rx(&mut victim, &sv, &f);
        }
        if victim.node.pending_reliable_dm_count() == 0
            && alt.node.pending_reliable_dm_count() == 0
            && honest.node.pending_reliable_dm_count() == 0
        {
            break;
        }
    }
    assert_eq!(victim.node.pending_reliable_dm_count(), 0);

    // --- 4. Should-Fix #1: Single non-ACKing insider downgrades to single-shot & stays < 25% EU 1% ---
    t += 3_700_000;
    sv.now.set(t);
    sa.now.set(t);
    victim.poll();
    alt.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sa);
    victim.reset_skd_reply_for_group(0);
    victim.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
    sv.out.borrow_mut().clear();
    let mut peak_single_reply_ms = 0u32;
    for _min in 0..60u64 {
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let rn = alt
            .node
            .build_sender_key_req_dm(0, victim.node_id(), 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut victim, &sv, &rb[..rn]);
        for _ in 0..60 {
            t += 1_000;
            sv.now.set(t);
            victim.poll();
            let _ = take_tx(&sv); // drop all replies -> insider never ACKs!
        }
        peak_single_reply_ms = peak_single_reply_ms.max(victim.node.recovery_reply_tx_airtime_ms());
    }
    let single_retries = sv.out.borrow().matches("TX] tag=DM_RETRY ").count()
        + sv.out.borrow().matches("TX] tag=DM_FLOOD_RETRY ").count();
    assert!(
        skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, alt.node_id(), (t / 1_000) as u32)
            || victim
                .skd_reply_ledgers
                .iter()
                .any(|e| e.used && e.peer_id == alt.node_id() && e.unacked_reply),
        "non-ACKing insider must be flagged unacked_reply=true after reply #1 exhausts"
    );
    assert!(
        single_retries <= 2,
        "single non-ACKing insider must only get retries on reply #1 (<= 2 retries total, got {single_retries})"
    );
    assert!(
        peak_single_reply_ms <= 8_500,
        "single non-ACKing insider must stay well below 35% reply cap (peak {peak_single_reply_ms} ms)"
    );
    assert!(
        victim.node.has_dm_session(&alt.node_id()),
        "non-ACKing insider must NOT trigger KC-04 teardown"
    );
    // Verified ACK from `alt` restores reliable replies (clears unacked_reply=false)!
    skd_reply_ledger_mark_unacked(
        &mut victim.skd_reply_ledgers,
        alt.node_id(),
        (t / 1_000) as u32,
    );
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("dm {a_hex} ping")).contains("ok"));
    for _ in 0..16 {
        t += 500;
        sv.now.set(t);
        sa.now.set(t);
        victim.poll();
        alt.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut alt, &sa, &f);
        }
        for f in take_tx(&sa) {
            rf_rx(&mut victim, &sv, &f);
        }
    }
    assert!(
        !skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, alt.node_id(), (t / 1_000) as u32),
        "verified ACK from peer must clear unacked_reply and restore reliable SKD replies"
    );

    // --- 5. Must-Fix #1 (E6F-ALT + SK6F-COMBO): alternating undecryptable/genuine group frames ---
    // MUST escalate to stop without looping (`<= 2` probes after first 10 min) AND honest sender
    // MUST still heal promptly (`<= 300 s`) even while alt alternates & sends non-ACKed reqs!
    t += 3_700_000;
    sv.now.set(t);
    sa.now.set(t);
    sh.now.set(t);
    victim.poll();
    alt.poll();
    honest.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sa);
    let _ = take_tx(&sh);
    victim.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    victim.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    skd_req_reply_reset_group(&mut victim.skd_req_reply_rates, 0);

    // Prepare honest sender with a fresh rotated key (victim missed push) for SK6F-COMBO at min 30.
    assert!(honest.node.rotate_own_sender_key(0, [0x55u8; 32]).is_ok());
    skd_req_reply_reset_group(&mut honest.skd_req_reply_rates, 0);
    let mut honest_healed_s: Option<u64> = None;
    let mut honest_start_t = 0u64;

    let mut per10_alt = Vec::new();
    let alt_id = alt.node_id();
    let mut alt_probes_total = 0usize;
    for ten in 0..9u64 {
        let before = alt_probes_total;
        for c in 0..5u64 {
            // Undecryptable signed frame from `alt` (wrong chain key temporarily).
            let saved = alt
                .node
                .group(0)
                .unwrap()
                .sender_chain_full(&alt_id)
                .unwrap();
            alt.node
                .group_mut(0)
                .unwrap()
                .set_sender_chain_with_epoch(alt_id, saved.0, [0xEE; 32], saved.2)
                .unwrap();
            alt.select_peer_by_index(None);
            alt.send_group_text("alt-garbage");
            alt.node
                .group_mut(0)
                .unwrap()
                .set_sender_chain_with_epoch(alt_id, saved.0, saved.1, saved.2)
                .unwrap();
            // Also hammer victim with a non-ACKed SenderKeyReq every cycle (SK6F-COMBO)!
            let mut rb = [0u8; LORA_MAX_FRAME_LEN];
            if let Ok(rn) =
                alt.node
                    .build_sender_key_req_dm(0, victim.node_id(), 3, false, t, &mut rb)
            {
                rf_rx(&mut victim, &sv, &rb[..rn]);
            }
            for _ in 0..60 {
                t += 1_000;
                sv.now.set(t);
                sa.now.set(t);
                sh.now.set(t);
                victim.poll();
                alt.poll();
                honest.poll();
                for f in take_tx(&sa) {
                    rf_rx(&mut victim, &sv, &f);
                }
                for f in take_tx(&sv) {
                    if let Ok(hdr) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                        if hdr.dst_tag == alt_id[0..4] && hdr.frame_type == FrameType::DmData {
                            // Count victim's recovery SKD_REQs to alt (ignore SKD_DM replies by len < 110).
                            if f.len() < 110 {
                                alt_probes_total += 1;
                            }
                            // Drop victim replies to alt so alt never ACKs & never heals garbage!
                        } else if hdr.dst_tag == honest.node_id()[0..4] {
                            rf_rx(&mut honest, &sh, &f);
                        }
                    }
                }
                for f in take_tx(&sh) {
                    rf_rx(&mut victim, &sv, &f);
                }
                if ten >= 3
                    && honest_healed_s.is_none()
                    && sv.out.borrow().contains("[KESTREL SKD_RX]")
                {
                    honest_healed_s = Some((t - honest_start_t) / 1_000);
                }
            }
            // Genuine signed frame from `alt` (must NOT pull stopped re-arm!).
            alt.select_peer_by_index(None);
            alt.send_group_text("alt-genuine");
            // At minute 30 (ten == 3, c == 0), honest sender starts texting every 2 min.
            if ten == 3 && c == 0 {
                honest_start_t = t;
                sv.out.borrow_mut().clear();
            }
            if ten >= 3 && honest_healed_s.is_none() {
                honest.select_peer_by_index(None);
                honest.send_group_text("honest-combo");
            }
            for _ in 0..60 {
                t += 1_000;
                sv.now.set(t);
                sa.now.set(t);
                sh.now.set(t);
                victim.poll();
                alt.poll();
                honest.poll();
                for f in take_tx(&sa) {
                    rf_rx(&mut victim, &sv, &f);
                }
                for f in take_tx(&sv) {
                    if let Ok(hdr) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                        if hdr.dst_tag == alt_id[0..4] && hdr.frame_type == FrameType::DmData {
                            if f.len() < 110 {
                                alt_probes_total += 1;
                            }
                        } else if hdr.dst_tag == honest.node_id()[0..4] {
                            rf_rx(&mut honest, &sh, &f);
                        }
                    }
                }
                for f in take_tx(&sh) {
                    rf_rx(&mut victim, &sv, &f);
                }
                if ten >= 3
                    && honest_healed_s.is_none()
                    && sv.out.borrow().contains("[KESTREL SKD_RX]")
                {
                    honest_healed_s = Some((t - honest_start_t) / 1_000);
                }
            }
        }
        per10_alt.push(alt_probes_total - before);
    }
    let after_burst: usize = per10_alt[2..].iter().sum();
    assert!(
        after_burst <= 2,
        "E6F-ALT: alternating garbage/genuine insider must escalate to stop without looping; per10={per10_alt:?}"
    );
    assert!(
        honest_healed_s.is_some_and(|s| s <= 300),
        "SK6F-COMBO: honest sender must heal promptly (<= 300 s) despite alt+non-ACK insider; healed={honest_healed_s:?}"
    );

    // --- 6. Removed-member 6-hour DM spam bound (Must-Fix #1) ---
    // Even if a removed member sends an authenticated DM every 2 min for 6 hours while also
    // emitting undecryptable group frames, victim sends <= 4 recovery probes over the full 6 hours!
    let mut probes_6h = 0usize;
    let now_s_rm = (t / 1_000) as u32;
    victim.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    victim.pending_skd_recovery = [PendingSkdRecovery::empty(); 8];
    victim.skd_recovery_states[0] = SkdRecoveryState {
        used: true,
        group_idx: 0,
        attempts: SKD_RECOVERY_MAX_ATTEMPTS,
        unanswered_reqs: 0,
        ever_synced: true,
        stop_rearms: 0,
        peer_id: alt_id,
        next_allowed_s: now_s_rm + SKD_RECOVERY_STOP_REARM_S,
        last_pull_s: 0,
        last_attempt_s: now_s_rm,
        last_trigger_epoch: 1,
        last_trigger_seq: 1,
    };
    for cycle in 0..180u64 {
        // Every 2 minutes: removed member sends an authenticated DM AND an undecryptable trigger.
        t += 120_000;
        let cur_s = (t / 1_000) as u32;
        sv.now.set(t);
        sa.now.set(t);
        skd_recovery_on_peer_auth_traffic(&mut victim.skd_recovery_states, alt_id, cur_s);
        if skd_recovery_can_schedule(&victim.skd_recovery_states, 0, alt_id, cur_s) {
            probes_6h += 1;
            skd_recovery_record_attempt_opts(
                &mut victim.skd_recovery_states,
                0,
                alt_id,
                cur_s,
                true,
                1,
                (cycle as u32) + 100,
                true,
            );
        }
    }
    assert!(
        probes_6h <= 4,
        "Must-Fix #1: removed member spamming DMs every 2 min for 6 h must cause <= 4 probes (got {probes_6h})"
    );
    assert!(
        victim.skd_recovery_states[0].stop_rearms >= 2,
        "Must-Fix #1: stop_rearms must escalate during DM spam (got {})",
        victim.skd_recovery_states[0].stop_rearms
    );

    // --- 7. T8 (budget-exhausted reply retry must not enqueue/evict) + U4 (GroupDelivered must not pull) ---
    t += 3_700_000;
    sv.now.set(t);
    sa.now.set(t);
    victim.poll();
    alt.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sa);
    skd_req_reply_reset_group(&mut victim.skd_req_reply_rates, 0);
    // U4: stopped recovery entry for `alt` on group 1 must NOT be pulled forward by a genuine
    // individually-signed GroupDelivered from `alt` on group 0!
    let now_s_u4 = (t / 1_000) as u32;
    victim.skd_recovery_states = [SkdRecoveryState::empty(); 16];
    victim.skd_recovery_states[0] = SkdRecoveryState {
        used: true,
        group_idx: 1,
        attempts: SKD_RECOVERY_MAX_ATTEMPTS,
        unanswered_reqs: 0,
        ever_synced: true,
        stop_rearms: 0,
        peer_id: alt_id,
        next_allowed_s: now_s_u4 + SKD_RECOVERY_STOP_REARM_S,
        last_pull_s: 0,
        last_attempt_s: now_s_u4,
        last_trigger_epoch: 1,
        last_trigger_seq: 1,
    };
    sv.out.borrow_mut().clear();
    alt.select_peer_by_index(None);
    alt.send_group_text("signed-group-no-pull");
    alt.drain_tx_queue(t);
    let g_frames = take_tx(&sa);
    assert!(!g_frames.is_empty(), "alt must emit a genuine group frame");
    for gf in g_frames {
        rf_rx(&mut victim, &sv, &gf);
    }
    assert!(
        sv.out.borrow().contains("[KESTREL GROUP_RX]"),
        "U4 setup: victim must actually decrypt GroupDelivered from alt; log={}",
        sv.out.borrow()
    );
    assert_eq!(
        victim.skd_recovery_states[0].next_allowed_s,
        now_s_u4 + SKD_RECOVERY_STOP_REARM_S,
        "U4: GroupDelivered must NOT pull stopped recovery forward"
    );
    // T8: queue a reliable RecoverySkdReply, exhaust reply budget, fill tx_queue (12 Relay + 4 Local),
    // and confirm the retry does NOT enqueue or evict any Relay slot!
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    assert!(victim.send_skd_for_group_opts(0, alt_id, t, false, true));
    // Drain the initial reply TX and drop it so the reliable DM retry will fire in ~20-35s.
    victim.drain_tx_queue(t);
    let _ = take_tx(&sv);
    assert!(victim.node.has_pending_reliable_dm_for(&alt_id));
    while victim.node.can_transmit_recovery_reply_airtime(160) {
        victim.node.record_recovery_reply_tx_airtime(160);
    }
    victim.tx_queue.iter_mut().for_each(|s| s.used = false);
    for _ in 0..(MAX_PENDING_TX - RESERVED_LOCAL_TX) {
        assert!(victim.enqueue_tx_class(&[0x33u8; 40], t + 300_000, "RELAY", TxClass::Relay));
    }
    for _ in 0..RESERVED_LOCAL_TX {
        assert!(victim.enqueue_tx_class(&[0x44u8; 40], t + 300_000, "LOCAL", TxClass::Local));
    }
    for _ in 0..60 {
        t += 1_000;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv);
    }
    let relay_remaining = victim
        .tx_queue
        .iter()
        .filter(|s| s.used && s.tx_class == TxClass::Relay)
        .count();
    assert_eq!(
        relay_remaining,
        MAX_PENDING_TX - RESERVED_LOCAL_TX,
        "T8: budget-exhausted recovery-reply retry must not enqueue or evict queued Relay frames"
    );
    // BA-S6: budget-refused retry must cancel the pending slot quietly without marking unacked_reply!
    assert!(
        !victim.node.has_pending_reliable_dm_for(&alt_id),
        "BA-S6: budget-refused reply retry must cancel pending reliable slot quietly"
    );
    assert!(
        !skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, alt_id, (t / 1_000) as u32),
        "BA-S6: budget-refused reply retry must NOT falsely mark honest requester unacked_reply"
    );
}

/// Pins `b95d53b` audit findings:
/// - Must-Fix #1 (`FXa`): responder-side Noise `DM_HS_MSG1` completion clears `unacked_reply`
///   so honest lossy requesters recover reliable replies instead of staying stranded.
/// - Should-Fix #1 (`G6-LATEACK`): per-requester rolling 1-hour reply airtime cap (`1/5` of 35%
///   reply cap = `2,520 ms` on EU 1%) bounds a late-ACKing insider (ACKing copy #3 every 60 s)
///   to `<= 2,520 ms` (`< 20%` of reply cap, `< 7%` of EU 1%) instead of `11,942 ms` (95%).
/// - Should-Fix #2 (`D1e`, `U5`, `U7`, `MC1`, `MC2`, `MC3`): reply exhaustion never feeds KC-04
///   teardown; in-flight reliable DM forces single-shot reply; ordinary DM exhaustion never sets
///   `unacked_reply`; worst-case `@KS status` line exceeds 360/368 B and delivers untruncated
///   `skd_fail=` and `skd_stopped=`.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m8_fxa_late_ack_d1e_u5_u7_and_status_length() {
    let (mut victim, sv) = boot_seed([0x81; 32]);
    let (mut peer, sp) = boot_seed([0x82; 32]);
    let mut t = 10_000u64;
    sv.now.set(t);
    sp.now.set(t);
    exchange_beacons(&mut victim, &sv, &mut peer, &sp);
    let mut cv = pair_comp(&mut victim, &sv, 0xE1);
    let mut cp = pair_comp(&mut peer, &sp, 0xE2);
    let v_id = victim.node_id();
    let p_id = peer.node_id();
    let v_hex = hex_enc(&v_id);
    let p_hex = hex_enc(&p_id);

    // Form group 0 + DM session on EU 1%.
    let gc = comp_cmd(&mut victim, &sv, &mut cv, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|w| w.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(comp_cmd(&mut peer, &sp, &mut cp, &std::format!("group_join {gid}")).contains("ok"));
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("pin {p_hex}")).contains("ok"));
    assert!(comp_cmd(&mut peer, &sp, &mut cp, &std::format!("pin {v_hex}")).contains("ok"));
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("group_add 0 {p_hex}")
    )
    .contains("ok"));
    assert!(comp_cmd(
        &mut peer,
        &sp,
        &mut cp,
        &std::format!("group_add 0 {v_hex}")
    )
    .contains("ok"));
    assert!(comp_cmd(&mut victim, &sv, &mut cv, &std::format!("dm_init {p_hex}")).contains("ok"));
    for _ in 0..24 {
        t += 500;
        sv.now.set(t);
        sp.now.set(t);
        victim.poll();
        peer.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut peer, &sp, &f);
        }
        for f in take_tx(&sp) {
            rf_rx(&mut victim, &sv, &f);
        }
    }
    assert!(victim.node.has_dm_session(&p_id) && peer.node.has_dm_session(&v_id));
    assert!(comp_cmd(&mut victim, &sv, &mut cv, "region eu868_1").contains("ok"));
    assert!(comp_cmd(&mut peer, &sp, &mut cp, "region eu868_1").contains("ok"));
    t += 3_700_000;
    sv.now.set(t);
    sp.now.set(t);
    victim.poll();
    peer.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sp);

    // --- 1. U7: ordinary owner DM exhaustion must NEVER set `unacked_reply` ---
    skd_req_reply_record(&mut victim.skd_req_reply_rates, 0, p_id, (t / 1_000) as u32);
    assert!(!skd_reply_ledger_is_unacked(
        &victim.skd_reply_ledgers,
        p_id,
        (t / 1_000) as u32
    ));
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("dm {p_hex} u7-drop")
    )
    .contains("ok"));
    for _ in 0..160 {
        t += 1_000;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv); // drop all DM copies -> ordinary DM exhausts
    }
    assert_eq!(victim.node.pending_reliable_dm_count(), 0);
    assert!(
        !skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, p_id, (t / 1_000) as u32),
        "U7: ordinary DM exhaustion must NOT set unacked_reply"
    );
    // Clear the 1 failure via an ACKed DM before testing D1e cleanly.
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("dm {p_hex} u7-ack")
    )
    .contains("ok"));
    for _ in 0..16 {
        t += 500;
        sv.now.set(t);
        sp.now.set(t);
        victim.poll();
        peer.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut peer, &sp, &f);
        }
        for f in take_tx(&sp) {
            rf_rx(&mut victim, &sv, &f);
        }
    }
    assert_eq!(victim.node.pending_reliable_dm_count(), 0);

    // --- 2. D1e (SKG-D1E): 1 reply exhaustion + 1 ordinary DM exhaustion keeps DM session ---
    t += 3_700_000;
    sv.now.set(t);
    sp.now.set(t);
    victim.poll();
    peer.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sp);
    victim.reset_skd_reply_for_group(0);
    victim.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
    let mut rb = [0u8; LORA_MAX_FRAME_LEN];
    let rn = peer
        .node
        .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
        .unwrap();
    rf_rx(&mut victim, &sv, &rb[..rn]);
    for _ in 0..160 {
        t += 1_000;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv); // drop all reply copies -> reply exhausts & marks unacked_reply
    }
    assert!(
        skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, p_id, (t / 1_000) as u32),
        "D1e setup: reply exhaustion must mark unacked_reply"
    );
    sv.out.borrow_mut().clear();
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("dm {p_hex} d1e-one")
    )
    .contains("ok"));
    for _ in 0..160 {
        t += 1_000;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv); // 1 ordinary DM exhaustion (total would be 2 if reply fed KC-04!)
    }
    assert!(
        victim.node.has_dm_session(&p_id),
        "D1e: reply exhaustion must NOT count toward KC-04 teardown"
    );
    assert!(
        !sv.out.borrow().contains("TX] tag=DM_HS_MSG1 "),
        "D1e: single ordinary DM exhaustion after reply exhaustion must not start DM_HS_MSG1"
    );

    // --- 3. Must-Fix #1 (FXa): responder-side DM_HS_MSG1 completion clears `unacked_reply` ---
    assert!(skd_reply_ledger_is_unacked(
        &victim.skd_reply_ledgers,
        p_id,
        (t / 1_000) as u32
    ));
    assert!(comp_cmd(&mut peer, &sp, &mut cp, &std::format!("dm_init {v_hex}")).contains("ok"));
    for _ in 0..24 {
        t += 500;
        sv.now.set(t);
        sp.now.set(t);
        victim.poll();
        peer.poll();
        for f in take_tx(&sp) {
            rf_rx(&mut victim, &sv, &f);
        }
        for f in take_tx(&sv) {
            rf_rx(&mut peer, &sp, &f);
        }
    }
    assert!(
        !skd_reply_ledger_is_unacked(&victim.skd_reply_ledgers, p_id, (t / 1_000) as u32),
        "FXa: responder-side Noise DM_HS_MSG1 completion must clear unacked_reply"
    );

    // --- 4. U5: SenderKeyReq while a reliable DM to `p_id` is already in flight sends single-shot ---
    t += 3_700_000;
    sv.now.set(t);
    sp.now.set(t);
    victim.poll();
    peer.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sp);
    victim.reset_skd_reply_for_group(0);
    victim.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
    // Start an ordinary reliable DM to `p_id` (drop copy 1 -> pending_reliable_dm_count == 1, !unacked).
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("dm {p_hex} u5-inflight")
    )
    .contains("ok"));
    for _ in 0..4 {
        t += 500;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv);
    }
    assert_eq!(victim.node.pending_reliable_dm_count(), 1);
    assert!(victim.node.has_pending_reliable_dm_for(&p_id));
    assert!(!skd_reply_ledger_is_unacked(
        &victim.skd_reply_ledgers,
        p_id,
        (t / 1_000) as u32
    ));
    // Now `peer` sends SenderKeyReq -> victim MUST downgrade reply to single-shot (pending stays 1!).
    let rn2 = peer
        .node
        .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
        .unwrap();
    rf_rx(&mut victim, &sv, &rb[..rn2]);
    for _ in 0..6 {
        t += 500;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv);
    }
    assert_eq!(
        victim.node.pending_reliable_dm_count(),
        1,
        "U5: SenderKeyReq while a reliable DM is already in flight must downgrade to single-shot"
    );
    // Drain the in-flight DM cleanly and send an ACKed DM to clear its failure counter.
    for _ in 0..160 {
        t += 1_000;
        sv.now.set(t);
        victim.poll();
        let _ = take_tx(&sv);
    }
    assert!(comp_cmd(
        &mut victim,
        &sv,
        &mut cv,
        &std::format!("dm {p_hex} u5-clear")
    )
    .contains("ok"));
    for _ in 0..16 {
        t += 500;
        sv.now.set(t);
        sp.now.set(t);
        victim.poll();
        peer.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut peer, &sp, &f);
        }
        for f in take_tx(&sp) {
            rf_rx(&mut victim, &sv, &f);
        }
    }

    // --- 5. Should-Fix #1 (G6-LATEACK): late-ACK insider (ACKs every 3rd copy) bounded on EU 1% ---
    assert!(comp_cmd(&mut victim, &sv, &mut cv, "region eu868_1").contains("ok"));
    assert!(comp_cmd(&mut peer, &sp, &mut cp, "region eu868_1").contains("ok"));
    t += 3_700_000;
    sv.now.set(t);
    sp.now.set(t);
    victim.poll();
    peer.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sp);
    victim.reset_skd_reply_for_group(0);
    victim.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
    let peer_cap = victim.node.recovery_reply_peer_cap_ms();
    assert_eq!(
        peer_cap, 4_200,
        "EU 1% per-requester reply cap must be 4_200 ms (1/3 of 12_600)"
    );
    let mut dm_seen = 0usize;
    let mut peak_reply_ms = 0u32;
    for _min in 0..60u64 {
        let rnl = peer
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut victim, &sv, &rb[..rnl]);
        for _ in 0..60 {
            t += 1_000;
            sv.now.set(t);
            sp.now.set(t);
            victim.poll();
            peer.poll();
            for f in take_tx(&sv) {
                if let Ok(hdr) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if hdr.frame_type == FrameType::DmData {
                        dm_seen += 1;
                    }
                }
                rf_rx(&mut peer, &sp, &f);
            }
            for f in take_tx(&sp) {
                let drop_ack = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                    h.frame_type == FrameType::AckReceipt && !dm_seen.is_multiple_of(3)
                });
                if !drop_ack {
                    rf_rx(&mut victim, &sv, &f);
                }
            }
        }
        peak_reply_ms = peak_reply_ms.max(victim.node.recovery_reply_tx_airtime_ms());
    }
    assert!(
        peak_reply_ms <= 4_265,
        "G6-LATEACK: late-ACKing insider must stay within the 4,265 ms (5-copy) per-peer ceiling (got {peak_reply_ms} ms)"
    );
    assert!(
        (3..=5).contains(&dm_seen),
        "G6-LATEACK: late-ACKing insider should receive 1 full reliable reply + at most 1-2 copies (got {dm_seen})"
    );

    // --- 6. MC1 + MC2 + MC3: worst-case `@KS status` length (> 360 B) fits untruncated ---
    // Simulates bench-dev's long `feats=insecure-bench-group,debug-plaintext-cli` + fault string
    // (+35 B longer than default `feats=default`), confirming `COMPANION_REPLY_BUF_LEN` and
    // `MAX_COMPANION_BYTES` never truncate `off_brand`, `skd_fail`, or `skd_stopped`.
    victim.board_name = "T-ECHO-LITE-BENCH-DEV-INSECURE-BENCH-GROUP-DEBUG-PLAINTEXT-CLI";
    victim.fault_mode = Some("corrupt_region_record_and_long_counters_1234567890");
    victim.skd_save_fail_streak = 3;
    victim.skd_recovery_states[0] = SkdRecoveryState {
        used: true,
        group_idx: 0,
        attempts: SKD_RECOVERY_MAX_ATTEMPTS,
        unanswered_reqs: 0,
        ever_synced: true,
        stop_rearms: 1,
        peer_id: [0x11; 8],
        next_allowed_s: u32::MAX,
        last_pull_s: 0,
        last_attempt_s: 1,
        last_trigger_epoch: 1,
        last_trigger_seq: 1,
    };
    victim.skd_recovery_states[1] = SkdRecoveryState {
        used: true,
        group_idx: 0,
        attempts: SKD_RECOVERY_MAX_ATTEMPTS,
        unanswered_reqs: 0,
        ever_synced: false,
        stop_rearms: 2,
        peer_id: [0x22; 8],
        next_allowed_s: u32::MAX,
        last_pull_s: 0,
        last_attempt_s: 1,
        last_trigger_epoch: 1,
        last_trigger_seq: 1,
    };
    victim.relay_count = 123_456;
    victim.off_branding = true;
    let st = comp_cmd(&mut victim, &sv, &mut cv, "status");
    assert!(
        st.len() > 360
            && st.contains("off_brand=on")
            && st.contains("skd_fail=3")
            && st.ends_with("skd_stopped=2"),
        "MC1/MC2/MC3: worst-case status reply (>360 B) must include untruncated off_brand/skd_fail/skd_stopped; got ({} B): {st}",
        st.len()
    );
    // Also verify MAX_COMPANION_BYTES handles a full COMPANION_REPLY_BUF_LEN reply without failing!
    let mut enc_probe = [0u8; MAX_COMPANION_BYTES];
    let probe_pt = [b'x'; COMPANION_REPLY_BUF_LEN];
    assert!(
        cv.encrypt_message(&probe_pt, &mut enc_probe).is_ok(),
        "MC1/MC2: MAX_COMPANION_BYTES must fit full COMPANION_REPLY_BUF_LEN plaintext + 16 B tag"
    );
}

/// Pins `55acaac` audit findings & new-code mutant teeth (`FX1..FX3`, `CN1..CN3`, `PM1`,
/// `PB1..PB16`, `H6-2GROUP`, `H6-S6-TX`, `SKP-2GW`, 30-min/`DM_DATA` mark expiry, and worst-case
/// fault status length):
/// 1. Sliding 3,600 s exact-second ledger unit invariants: window edge, full 8-byte `peer_id`
///    isolation (no 4-byte tag collision), exact `<=` boundary, >16 peer eviction (inactive first,
///    LRU active fallback, fresh TX insert), 8-slot conservative coalescing, 30-min mark expiry.
/// 2. `CN2`: pending owner DM survives `cancel_reliable_recovery_reply` for the same peer.
/// 3. `SKP-FXCLR` (`FX1`/`FX2`/`FX3`): replayed Msg1, forged Msg1, and Msg2 on V-initiated HS all
///    preserve `unacked_reply`; fresh X-initiated Msg1 clears it; authenticated `DM_DATA` clears it.
/// 4. `SKP-PM1`: cross-group mark applies without a second group entry.
/// 5. `H6-S6-TX` (`per_peer = false` & `true`): CAD-deferred final reliable copy refused at TX-time
///    cancels pending recovery reply quietly without marking `unacked_reply`.
/// 6. `H6-2GROUP`: honest 2-group member heals g1 in `< 20 min` despite 2 lost g0 copies + 1 lost g1.
/// 7. `SKP-2GW`: two-group steering (`hand-2g`, `hc-2g`, `hand-1g`, `spam-2g`) stays bounded across
///    every sliding 3,600 s window (`hand-1g <= 3_412 ms`, all 4 schedules `<= 4_265 ms`).
#[cfg(not(feature = "insecure-bench-group"))]
fn pr6_m9_is_ft(f: &[u8], ft: FrameType) -> bool {
    FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| h.frame_type == ft)
}

#[cfg(not(feature = "insecure-bench-group"))]
#[allow(clippy::type_complexity)]
fn pr6_m9_setup_2g(
    seed: u8,
    region: &str,
) -> (
    std::boxed::Box<A>,
    Rc<Sh>,
    CompanionSession,
    std::boxed::Box<A>,
    Rc<Sh>,
    CompanionSession,
    u64,
) {
    let (v_raw, sv) = boot_seed([seed; 32]);
    let (x_raw, sx) = boot_seed([seed.wrapping_add(1); 32]);
    let mut v = std::boxed::Box::new(v_raw);
    let mut x = std::boxed::Box::new(x_raw);
    exchange_beacons(&mut v, &sv, &mut x, &sx);
    let mut cv = pair_comp(&mut v, &sv, 0xF1);
    let mut cx = pair_comp(&mut x, &sx, 0xF2);
    let v_id = v.node_id();
    let x_id = x.node_id();
    let v_hex = hex_enc(&v_id);
    let x_hex = hex_enc(&x_id);
    assert!(comp_cmd(&mut v, &sv, &mut cv, &std::format!("pin {x_hex}")).contains("ok"));
    assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("pin {v_hex}")).contains("ok"));
    for g in 0..2usize {
        let gc = comp_cmd(&mut v, &sv, &mut cv, "group_create");
        let gid = gc
            .split_whitespace()
            .find_map(|w| w.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("group_join {gid}")).contains("ok"));
        assert!(
            comp_cmd(&mut v, &sv, &mut cv, &std::format!("group_add {g} {x_hex}")).contains("ok")
        );
        assert!(
            comp_cmd(&mut x, &sx, &mut cx, &std::format!("group_add {g} {v_hex}")).contains("ok")
        );
    }
    let mut t = sv.now.get().max(sx.now.get()) + 1_000;
    sv.now.set(t);
    sx.now.set(t);
    assert!(comp_cmd(&mut v, &sv, &mut cv, &std::format!("dm_init {x_hex}")).contains("ok"));
    for _ in 0..40 {
        t += 500;
        sv.now.set(t);
        sx.now.set(t);
        v.poll();
        x.poll();
        for f in take_tx(&sv) {
            rf_rx(&mut x, &sx, &f);
        }
        for f in take_tx(&sx) {
            rf_rx(&mut v, &sv, &f);
        }
        if v.node.has_dm_session(&x_id)
            && x.node.has_dm_session(&v_id)
            && v.node.pending_reliable_dm_count() == 0
            && v.tx_queue.iter().all(|q| !q.used)
        {
            break;
        }
    }
    assert!(v.node.has_dm_session(&x_id) && x.node.has_dm_session(&v_id));
    assert!(comp_cmd(&mut v, &sv, &mut cv, &std::format!("region {region}")).contains("ok"));
    assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("region {region}")).contains("ok"));
    t += 3_700_000;
    sv.now.set(t);
    sx.now.set(t);
    v.poll();
    x.poll();
    let _ = take_tx(&sv);
    let _ = take_tx(&sx);
    v.skd_req_reply_rates = [SkdReplyRate::empty(); 16];
    v.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
    (v, sv, cv, x, sx, cx, t)
}

#[cfg(not(feature = "insecure-bench-group"))]
#[allow(clippy::too_many_arguments)]
fn pr6_m9_run_pair(
    v: &mut A,
    sv: &Rc<Sh>,
    x: &mut A,
    sx: &Rc<Sh>,
    t: &mut u64,
    ms: u64,
    drop_v: &mut dyn FnMut(&[u8]) -> bool,
    drop_x: &mut dyn FnMut(&[u8]) -> bool,
) -> Vec<(u64, Vec<u8>)> {
    let t0 = *t;
    let mut out = Vec::new();
    while *t - t0 < ms {
        *t += 500;
        sv.now.set(*t);
        sx.now.set(*t);
        v.poll();
        x.poll();
        for f in take_tx(sv) {
            out.push((*t, f.clone()));
            if !drop_v(&f) {
                rf_rx(x, sx, &f);
            }
        }
        for f in take_tx(sx) {
            if !drop_x(&f) {
                rf_rx(v, sv, &f);
            }
        }
    }
    out
}

#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m9a_sliding_ledger_units_and_mark_clearing() {
    // --- 1. Pure unit teeth for SkdPeerReplyLedger ---
    let cap = 4_200u32;
    let peer_a = [1, 2, 3, 4, 0xAA, 0xAA, 0xAA, 0xAA];
    let peer_b = [1, 2, 3, 4, 0xBB, 0xBB, 0xBB, 0xBB]; // same 4-byte prefix!

    // 1a. Full 8-byte peer_id isolation (no 4-byte tag collision) & exact `<=` boundary (PB16).
    let mut led = [SkdPeerReplyLedger::empty(); 16];
    skd_reply_ledger_record_tx(&mut led, peer_a, 0, 1, 1, 1_000, 3_347, false, true);
    assert_eq!(skd_reply_ledger_spent_ms(&led, peer_a, 1_000), 3_347);
    assert_eq!(
        skd_reply_ledger_spent_ms(&led, peer_b, 1_000),
        0,
        "full 8-byte peer_id must isolate peers sharing a 4-byte prefix"
    );
    assert!(
        skd_reply_ledger_can_spend(&led, peer_a, 1_000, 853, cap, false),
        "PB16: spent + air == cap (3347 + 853 == 4200) must be allowed"
    );
    assert!(
        !skd_reply_ledger_can_spend(&led, peer_a, 1_000, 854, cap, false),
        "PB16: spent + air == cap + 1 (4201 > 4200) must be refused"
    );
    assert!(
        skd_reply_ledger_can_spend(&led, peer_b, 1_000, 853, cap, false),
        "peer_b must not share peer_a's budget"
    );
    skd_reply_ledger_record_tx(&mut led, peer_a, 0, 1, 2, 1_000, 853, false, false);
    assert_eq!(skd_reply_ledger_spent_ms(&led, peer_a, 1_000), 4_200);
    assert!(
        skd_reply_ledger_can_spend(&led, peer_a, 1_000, 853, cap, true),
        "reliable check allows spent == cap (<=) so final in-flight copy completes"
    );
    skd_reply_ledger_record_tx(&mut led, peer_a, 0, 1, 3, 1_000, 1, false, false);
    assert!(
        !skd_reply_ledger_can_spend(&led, peer_a, 1_000, 853, cap, true),
        "spent > cap (4201 > 4200) must be refused even for reliable replies"
    );

    // 1b. Conservative whole-second sliding window edge (`now - ts <= 3600` stays live; `3601`
    // expires — closes `I7-SLOP`, kills tumbling window, PB4 never rolls, PB5 600 s).
    let mut win_led = [SkdPeerReplyLedger::empty(); 16];
    skd_reply_ledger_record_tx(&mut win_led, peer_a, 0, 1, 1, 1_000, 853, false, true);
    skd_reply_ledger_record_tx(&mut win_led, peer_a, 0, 1, 2, 4_590, 3_300, false, false);
    assert_eq!(
        skd_reply_ledger_spent_ms(&win_led, peer_a, 1_600),
        853 + 3_300
    );
    assert_eq!(
        skd_reply_ledger_spent_ms(&win_led, peer_a, 4_600),
        853 + 3_300,
        "at t=4600 (now - ts == 3600), t=1000 MUST remain live so sub-second rounding never under-counts"
    );
    assert!(
        !skd_reply_ledger_can_spend(&win_led, peer_a, 4_600, 853, cap, false),
        "at t=4600, 4153 + 853 > 4200 must be refused (I7-SLOP)"
    );
    assert_eq!(
        skd_reply_ledger_spent_ms(&win_led, peer_a, 4_601),
        3_300,
        "at t=4601 (now - ts == 3601), ONLY the t=1000 event expires; t=4590 stays charged"
    );
    assert!(
        skd_reply_ledger_can_spend(&win_led, peer_a, 4_601, 853, cap, false),
        "at t=4601, 3300 + 853 = 4153 <= 4200 must be allowed"
    );
    assert!(
        !skd_reply_ledger_can_spend(&win_led, peer_a, 4_601, 901, cap, false),
        "sliding window must NOT forget the 3300 ms event from 11 s ago"
    );
    // 1b2. Randomized exact-sum coalescing property (`i7_ledger_units`, kills mutant L2):
    // across 120 dense/sparse random streams, coalescing into the newer timestamp never under-counts.
    let mut prng = 0x5EED_7777_1234_5678u64;
    let mut next_u64 = || {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        prng
    };
    for run in 0..120u32 {
        let mut rled = [SkdPeerReplyLedger::empty(); 16];
        let mut exact: Vec<(u32, u32)> = Vec::new();
        let mut t_s = 10_000u32;
        let dense = run % 2 == 0;
        for _ in 0..80 {
            let step = if dense {
                1 + (next_u64() % 600) as u32
            } else {
                1 + (next_u64() % 2_400) as u32
            };
            t_s += step;
            let air = 100 + (next_u64() % 1_900) as u32;
            skd_reply_ledger_record_tx(&mut rled, peer_a, 0, 0, 0, t_s, air, false, false);
            exact.push((t_s, air));
            for probe in [0u32, 1, 1_800, 3_600, 3_601, 5_000] {
                let q = t_s + probe;
                let ex: u32 = exact
                    .iter()
                    .filter(|&&(ts, _)| q.saturating_sub(ts) <= SKD_PEER_LEDGER_WINDOW_S)
                    .map(|&(_, a)| a)
                    .sum();
                let lg = skd_reply_ledger_spent_ms(&rled, peer_a, q);
                assert!(
                    lg >= ex,
                    "L2: coalescing under-counted spend (ledger={lg} < exact={ex} at q={q}, run={run})"
                );
            }
        }
    }
    // 1b3. SKK2: 30-minute quiet streak reset on `SkdReplyRate` (`skd_req_reply_record`).
    let mut rr = [SkdReplyRate::empty(); 16];
    skd_req_reply_record(&mut rr, 0, peer_a, 1_000);
    skd_req_reply_record(&mut rr, 0, peer_a, 1_100);
    skd_req_reply_record(&mut rr, 0, peer_a, 1_300);
    assert!(
        skd_req_reply_cooldown_active(&rr, 0, peer_a, 1_300 + 200),
        "streak=3 backs off to 240 s"
    );
    skd_req_reply_record(&mut rr, 0, peer_a, 1_300 + SKD_REQ_REPLY_STREAK_RESET_S);
    assert!(
        !skd_req_reply_cooldown_active(
            &rr,
            0,
            peer_a,
            1_300 + SKD_REQ_REPLY_STREAK_RESET_S + SKD_RECOVERY_COOLDOWN_S
        ),
        "SKK2: after 30 min quiet, streak resets to 1 (60 s cooldown, not 480 s)"
    );

    // 1c. 30-min mark expiry (`SKD_REQ_REPLY_STREAK_RESET_S`).
    skd_reply_ledger_mark_unacked(&mut win_led, peer_a, 10_000);
    assert!(skd_reply_ledger_is_unacked(&win_led, peer_a, 10_000));
    assert!(skd_reply_ledger_is_unacked(
        &win_led,
        peer_a,
        10_000 + SKD_REQ_REPLY_STREAK_RESET_S - 1
    ));
    assert!(
        !skd_reply_ledger_is_unacked(&win_led, peer_a, 10_000 + SKD_REQ_REPLY_STREAK_RESET_S),
        "unacked_reply must expire automatically after 30 min (SKD_REQ_REPLY_STREAK_RESET_S)"
    );

    // 1d. Table overflow & eviction (`PB6`, `PB7`, `PB8`, `PB9`) + 8-slot conservative coalescing.
    let mut ev_led = [SkdPeerReplyLedger::empty(); 16];
    let mut now = 20_000u32;
    let active_oldest = [0x10; 8];
    skd_reply_ledger_record_tx(&mut ev_led, active_oldest, 0, 1, 1, now, 3_400, false, true);
    skd_reply_ledger_mark_unacked(&mut ev_led, active_oldest, now);
    for i in 1..15u8 {
        now += 10;
        skd_reply_ledger_record_tx(&mut ev_led, [0x10 + i; 8], 0, 1, 1, now, 853, false, true);
    }
    // 16th entry: newer `last_s`, but INACTIVE (0 spend, unmarked) -> MUST be evicted first!
    now += 10;
    let inactive_newer = [0x99; 8];
    let _ = skd_reply_ledger_slot_mut(&mut ev_led, inactive_newer, now);
    now += 10;
    let peer_17 = [0xAA; 8];
    skd_reply_ledger_record_tx(&mut ev_led, peer_17, 0, 1, 1, now, 853, false, true);
    assert!(
        ev_led.iter().any(|e| e.used && e.peer_id == active_oldest),
        "PB7/PB8: inactive entry must be evicted before older active entry"
    );
    assert!(
        !ev_led.iter().any(|e| e.used && e.peer_id == inactive_newer),
        "PB7/PB8: inactive entry should be the victim"
    );
    assert_eq!(
        skd_reply_ledger_spent_ms(&ev_led, peer_17, now),
        853,
        "PB9: 17th requester must be inserted and metered on eviction"
    );
    // Now all 16 entries are active -> 18th requester evicts LRU active (`active_oldest`).
    now += 10;
    let peer_18 = [0xBB; 8];
    skd_reply_ledger_record_tx(&mut ev_led, peer_18, 0, 1, 1, now, 900, false, true);
    assert!(
        !ev_led.iter().any(|e| e.used && e.peer_id == active_oldest),
        "all-active table must evict LRU active entry"
    );
    assert_eq!(skd_reply_ledger_spent_ms(&ev_led, peer_18, now), 900);
    // 8-slot conservative coalescing: 10 events in 1 hour never under-count total spend!
    let mut coal = [SkdPeerReplyLedger::empty(); 16];
    for i in 0..10u32 {
        skd_reply_ledger_record_tx(
            &mut coal,
            peer_a,
            0,
            1,
            i + 1,
            50_000 + i * 10,
            500,
            false,
            false,
        );
    }
    assert_eq!(
        skd_reply_ledger_spent_ms(&coal, peer_a, 50_100),
        5_000,
        "8-slot conservative coalescing must never under-count spend"
    );

    // --- 2a. CN2: pending owner DM survives cancel_reliable_recovery_reply ---
    {
        let (mut v, sv, mut cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x61, "us915");
        let x_id = x.node_id();
        let x_hex = hex_enc(&x_id);
        assert!(
            comp_cmd(&mut v, &sv, &mut cv, &std::format!("dm {x_hex} cn2-owner")).contains("ok")
        );
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            2_000,
            &mut |_| true,
            &mut |_| false,
        );
        assert_eq!(v.node.pending_reliable_dm_count(), 1);
        v.node.cancel_reliable_recovery_reply(&x_id);
        assert_eq!(
            v.node.pending_reliable_dm_count(),
            1,
            "CN2: cancel_reliable_recovery_reply must NOT cancel an ordinary owner DM"
        );
    }

    // --- 2b. SKP-FXCLR (FX1/FX2/FX3) + authenticated DM_DATA clear ---
    {
        let (mut v, sv, mut cv, mut x, sx, mut cx, mut t) = pr6_m9_setup_2g(0x6C, "us915");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let v_hex = hex_enc(&v_id);
        let x_hex = hex_enc(&x_id);
        let mut msg1_frames = Vec::new();
        assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("dm_init {v_hex}")).contains("ok"));
        for _ in 0..40 {
            t += 500;
            sv.now.set(t);
            sx.now.set(t);
            v.poll();
            x.poll();
            for f in take_tx(&sx) {
                if pr6_m9_is_ft(&f, FrameType::DmHandshake)
                    && f.get(HEADER_LEN) == Some(&HS_STAGE_MSG1)
                {
                    msg1_frames.push(f.clone());
                }
                if !pr6_m9_is_ft(&f, FrameType::AckReceipt) {
                    rf_rx(&mut v, &sv, &f);
                }
            }
            for f in take_tx(&sv) {
                rf_rx(&mut x, &sx, &f);
            }
        }
        assert!(!msg1_frames.is_empty(), "captured X Msg1");
        t += 5_000;
        sv.now.set(t);
        sx.now.set(t);
        skd_reply_ledger_mark_unacked(&mut v.skd_reply_ledgers, x_id, (t / 1_000) as u32);
        assert!(skd_reply_ledger_is_unacked(
            &v.skd_reply_ledgers,
            x_id,
            (t / 1_000) as u32
        ));
        // (a) Replayed Msg1 must NOT clear mark (FX2).
        rf_rx(&mut v, &sv, &msg1_frames[0]);
        let _ = take_tx(&sv);
        assert!(
            skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "FX2: replayed Msg1 must NOT clear unacked_reply"
        );
        // (b) Forged Msg1 (fresh seq, corrupted AEAD) must NOT clear mark (FX2).
        t += 2_000;
        sv.now.set(t);
        let mut forged = msg1_frames[0].clone();
        let mut fh = FrameHeader::decode(&forged, LORA_MAX_FRAME_LEN).unwrap();
        fh.seq = fh.seq.wrapping_add(10_000);
        fh.encode(&mut forged).unwrap();
        let fn_len = forged.len();
        forged[fn_len - 3] ^= 0x5A;
        rf_rx(&mut v, &sv, &forged);
        let _ = take_tx(&sv);
        assert!(
            skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "FX2: forged Msg1 must NOT clear unacked_reply"
        );
        // (c) Msg2 answering V-initiated handshake must NOT clear mark (FX3).
        t += 30_000;
        sv.now.set(t);
        sx.now.set(t);
        assert!(comp_cmd(&mut v, &sv, &mut cv, &std::format!("dm_init {x_hex}")).contains("ok"));
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            20_000,
            &mut |_| false,
            &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt),
        );
        assert!(
            skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "FX3: Msg2 from X answering V-initiated handshake must NOT clear unacked_reply"
        );
        // (d) Fresh authenticated X-initiated Msg1 MUST clear mark (FX1).
        t += 30_000;
        sv.now.set(t);
        sx.now.set(t);
        assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("dm_init {v_hex}")).contains("ok"));
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            20_000,
            &mut |_| false,
            &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt),
        );
        assert!(
            !skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "FX1: fresh authenticated X Msg1 must clear unacked_reply"
        );
        // (e) Authenticated DM_DATA from X clears mark, whereas SenderKeyReq alone does NOT.
        // First settle the new session established in (d) cleanly on both sides.
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            20_000,
            &mut |_| false,
            &mut |_| false,
        );
        v.tx_queue.iter_mut().for_each(|q| q.used = false);
        x.tx_queue.iter_mut().for_each(|q| q.used = false);
        let _ = take_tx(&sv);
        let _ = take_tx(&sx);
        skd_reply_ledger_mark_unacked(&mut v.skd_reply_ledgers, x_id, (t / 1_000) as u32);
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let rn = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..rn]);
        let _ = take_tx(&sv);
        assert!(
            skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "SenderKeyReq alone must NOT clear unacked_reply"
        );
        sv.out.borrow_mut().clear();
        assert!(comp_cmd(&mut x, &sx, &mut cx, &std::format!("dm {v_hex} hi-dm")).contains("ok"));
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            6_000,
            &mut |_| false,
            &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt),
        );
        assert!(
            !skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "authenticated DM_DATA from peer must clear unacked_reply; v_out={}",
            sv.out.borrow()
        );
    }

    // --- 2c. SKP-PM1: cross-group mark applies without a second group entry ---
    {
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x9C, "us915");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let x_tag = [x_id[0], x_id[1], x_id[2], x_id[3]];
        let is_dm_x = |f: &[u8]| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
        };
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let n0 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n0]);
        let f0 = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            120_000,
            &mut |_| false,
            &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt),
        );
        assert_eq!(f0.iter().filter(|(_, f)| is_dm_x(f)).count(), 3);
        assert!(skd_reply_ledger_is_unacked(
            &v.skd_reply_ledgers,
            x_id,
            (t / 1_000) as u32
        ));
        assert!(
            !v.skd_req_reply_rates
                .iter()
                .any(|e| e.used && e.peer_id == x_id && e.group_idx == 1),
            "group-1 cooldown entry must not exist yet"
        );
        let n1 = x
            .node
            .build_sender_key_req_dm(1, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n1]);
        let f1 = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            120_000,
            &mut |_| false,
            &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt),
        );
        assert_eq!(
            f1.iter().filter(|(_, f)| is_dm_x(f)).count(),
            1,
            "PM1: group-1 reply must be single-shot once X is marked via group 0"
        );
    }
}

#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m9b_tx_cancel_gates_post_ack_and_status_width() {
    // --- 2d. H6-S6-TX: TX-time gate refusal (global AND per-peer) cancels quietly ---
    for per_peer in [false, true] {
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x4D, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let n0 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n0]);
        let mut copies = 0usize;
        let mut armed = false;
        let mut filled = false;
        for _ in 0..600 {
            t += 100;
            sv.now.set(t);
            sx.now.set(t);
            if copies == 2 && !armed {
                sv.cad_busy_once.set(true);
                armed = true;
            }
            v.poll();
            if armed
                && !filled
                && v.tx_queue
                    .iter()
                    .any(|q| q.used && q.tx_class == TxClass::RecoveryReply && q.cad_retries > 0)
            {
                if per_peer {
                    skd_reply_ledger_record_tx(
                        &mut v.skd_reply_ledgers,
                        x_id,
                        0,
                        1,
                        999,
                        (t / 1_000) as u32,
                        4_300,
                        false,
                        false,
                    );
                } else {
                    while v.node.can_transmit_recovery_reply_airtime(40) {
                        v.node.record_recovery_reply_tx_airtime(40);
                        v.node.record_tx_airtime(40);
                    }
                }
                filled = true;
            }
            for f in take_tx(&sv) {
                if pr6_m9_is_ft(&f, FrameType::DmData) {
                    copies += 1;
                }
            }
        }
        assert!(filled, "H6-S6-TX setup must defer final copy via CAD");
        assert_eq!(
            copies, 2,
            "H6-S6-TX final copy must be refused at TX time (per_peer={per_peer})"
        );
        assert_eq!(
            v.node.pending_reliable_dm_count(),
            0,
            "H6-S6-TX pending recovery reply must be cancelled quietly (per_peer={per_peer})"
        );
        assert!(
            !skd_reply_ledger_is_unacked(&v.skd_reply_ledgers, x_id, (t / 1_000) as u32),
            "H6-S6-TX TX-time refusal must NOT falsely mark honest requester (per_peer={per_peer})"
        );
    }

    // --- 2g. Worst-case fault status line (arithmetic width check <= COMPANION_REPLY_BUF_LEN = 512) ---
    {
        let (mut v, sv, mut cv, _x, _sx, _cx, _t) = pr6_m9_setup_2g(0x5F, "eu868_1");
        v.board_name = "nrf52840-dongle";
        v.storage_ok = false;
        v.radio_ready = false;
        v.relay_count = u32::MAX;
        v.ble_lora_bridge_enabled = false;
        v.ble_uplink_enabled = false;
        v.ble_bridge_dropped_duty = u32::MAX;
        v.ble_bridge_dropped_policy = u32::MAX;
        v.off_branding = false;
        v.skd_save_fail_streak = u8::MAX;
        v.fault_mode = Some("FLAVOUR FAULT");
        for (i, st_entry) in v.skd_recovery_states.iter_mut().enumerate() {
            st_entry.used = true;
            st_entry.group_idx = 0;
            st_entry.peer_id = [i as u8 + 1; 8];
            st_entry.attempts = SKD_RECOVERY_MAX_ATTEMPTS;
        }
        let st = comp_cmd(&mut v, &sv, &mut cv, "status");
        let field = |k: &str| {
            st.split_whitespace()
                .find_map(|w| w.strip_prefix(k))
                .unwrap_or("")
                .len()
        };
        // Account for EVERY variable-width field across both PR #6 and PR #7, including
        // 16-char build id, `flav=bench-dev` (9), both dev features (40), `drive=-128` (4),
        // `out=-128.0` (6), `ble_allow=16` (2), `ble_br_drop=u32::MAX/u32::MAX` (21),
        // and `ble_auth=16` (2).
        let widen: usize = ["tx=", "rx=", "sec_auth=", "sec_rpl=", "sec_kc="]
            .iter()
            .map(|k| 10usize.saturating_sub(field(k)))
            .sum::<usize>()
            + 5usize.saturating_sub(field("ep="))
            + 2usize.saturating_sub(field("peers="))
            + 2usize.saturating_sub(field("rts="))
            + 8usize.saturating_sub(field("role="))
            + 4usize.saturating_sub(field("drive="))
            + 6usize.saturating_sub(field("out="))
            + 3usize.saturating_sub(field("ble_brg="))
            + 2usize.saturating_sub(field("ble_allow="))
            + 21usize.saturating_sub(field("ble_br_drop="))
            + 2usize.saturating_sub(field("ble_auth="))
            + 3usize.saturating_sub(field("ble_upl="))
            + 16usize.saturating_sub(field("build="))
            + 9usize.saturating_sub(field("flav="))
            + 40usize.saturating_sub(field("feats="));
        assert!(
            st.len() + widen <= COMPANION_REPLY_BUF_LEN,
            "worst-case fault status line ({} + {widen} = {} B) must fit COMPANION_REPLY_BUF_LEN ({COMPANION_REPLY_BUF_LEN})",
            st.len(),
            st.len() + widen
        );
        assert!(st.ends_with("skd_stopped=16"), "status truncated: {st}");
    }

    // --- 2h. PB10 (retry per-peer gate), PB12 (prebuild per-peer gate), and repeat honest re-needs ---
    {
        let (mut v, sv, _cv, mut x, _sx, _cx, mut t) = pr6_m9_setup_2g(0x7E, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];

        // PB12: peer ledger over cap (global reply budget still plenty!) -> SenderKeyRequested
        // prebuild gate must neither build a reliable slot nor enqueue SKD_DM!
        skd_reply_ledger_record_tx(
            &mut v.skd_reply_ledgers,
            x_id,
            0,
            1,
            1,
            (t / 1_000) as u32,
            4_300,
            false,
            true,
        );
        v.tx_queue.iter_mut().for_each(|q| q.used = false);
        let rn = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..rn]);
        assert!(
            v.tx_queue.iter().all(|q| !q.used || q.tag != "SKD_DM"),
            "PB12: prebuild per-peer gate must prevent enqueueing SKD_DM when peer cap is full"
        );
        assert_eq!(
            v.node.pending_reliable_dm_count(),
            0,
            "PB12: prebuild per-peer gate must not track a reliable slot when peer cap is full"
        );

        // PB10: retry-poll per-peer gate must refuse before enqueueing (never evicting Relay slots).
        v.skd_req_reply_rates = [SkdReplyRate::empty(); 16];
        v.skd_reply_ledgers = [SkdPeerReplyLedger::empty(); 16];
        assert!(v.send_skd_for_group_opts(0, x_id, t, false, true));
        v.drain_tx_queue(t);
        let _ = take_tx(&sv);
        assert!(v.node.has_pending_reliable_dm_for(&x_id));
        skd_reply_ledger_record_tx(
            &mut v.skd_reply_ledgers,
            x_id,
            0,
            1,
            2,
            (t / 1_000) as u32,
            4_300,
            false,
            false,
        );
        v.tx_queue.iter_mut().for_each(|q| q.used = false);
        for _ in 0..(MAX_PENDING_TX - RESERVED_LOCAL_TX) {
            assert!(v.enqueue_tx_class(&[0x33u8; 40], t + 300_000, "RELAY", TxClass::Relay));
        }
        for _ in 0..RESERVED_LOCAL_TX {
            assert!(v.enqueue_tx_class(&[0x44u8; 40], t + 300_000, "LOCAL", TxClass::Local));
        }
        for _ in 0..45 {
            t += 1_000;
            sv.now.set(t);
            v.poll();
            let _ = take_tx(&sv);
        }
        assert_eq!(
            v.tx_queue
                .iter()
                .filter(|q| q.used && q.tx_class == TxClass::Relay)
                .count(),
            MAX_PENDING_TX - RESERVED_LOCAL_TX,
            "PB10: retry per-peer gate must refuse before enqueueing/evicting queued Relay frames"
        );
        assert!(!v.node.has_pending_reliable_dm_for(&x_id));
    }
    {
        // Honest repeat re-requests after ACK (three re-needs 5 min apart within 1 hour) on BOTH
        // US915 and EU 1%: with the obsolete post-ACK cooldown, 30-min single-shot, and `repeat_1h`
        // rules all removed, even a 3rd honest re-need that crosses `cap` by < 1 copy (5 copies =
        // 4,265 ms on EU 1%) still heals cleanly with `want_ack=true` instead of stranding!
        for reg in ["us915", "eu868_1"] {
            let (mut vu, svu, _cvu, mut xu, sxu, _cxu, mut tu) = pr6_m9_setup_2g(0x7F, reg);
            let vu_id = vu.node_id();
            let xu_id = xu.node_id();
            let mut rb = [0u8; LORA_MAX_FRAME_LEN];
            // 1. Initial recovery request -> ACKed cleanly (1 copy = 853 ms on EU 1%).
            let n1 = xu
                .node
                .build_sender_key_req_dm(0, vu_id, 3, false, tu, &mut rb)
                .unwrap();
            rf_rx(&mut vu, &svu, &rb[..n1]);
            let f1 = pr6_m9_run_pair(
                &mut vu,
                &svu,
                &mut xu,
                &sxu,
                &mut tu,
                10_000,
                &mut |_| false,
                &mut |_| false,
            );
            assert!(f1.iter().any(|(_, f)| pr6_m9_is_ft(f, FrameType::DmData)));
            // 2. Honest member crashes/reboots 5 min (300 s) later with first copy dropped ->
            //    receives 2 copies (total 3 = 2,559 ms) & heals!
            tu += 300_000;
            svu.now.set(tu);
            sxu.now.set(tu);
            let n2 = xu
                .node
                .build_sender_key_req_dm(0, vu_id, 3, false, tu, &mut rb)
                .unwrap();
            rf_rx(&mut vu, &svu, &rb[..n2]);
            let mut dropped_first = false;
            let f2 = pr6_m9_run_pair(
                &mut vu,
                &svu,
                &mut xu,
                &sxu,
                &mut tu,
                40_000,
                &mut |f| {
                    if pr6_m9_is_ft(f, FrameType::DmData) && !dropped_first {
                        dropped_first = true;
                        true
                    } else {
                        false
                    }
                },
                &mut |_| false,
            );
            let dm_copies = f2
                .iter()
                .filter(|(_, f)| pr6_m9_is_ft(f, FrameType::DmData))
                .count();
            assert!(
                dm_copies >= 2,
                "{reg}: honest re-request #2 5 min after ACK must receive reliable retry after first copy drops, got {dm_copies}"
            );
            assert!(
                !vu.node.has_pending_reliable_dm_for(&xu_id),
                "{reg}: honest re-request #2 must heal and clear pending reliable DM via ACK"
            );
            assert!(
                !skd_reply_ledger_is_unacked(&vu.skd_reply_ledgers, xu_id, (tu / 1_000) as u32),
                "{reg}: honest re-request #2 must not leave requester marked unacked"
            );
            // 3. Third honest re-need another 5 min later with first copy dropped (copies #4 and #5
            //    = 3,412 ms -> 4,265 ms on EU 1%): without `repeat_1h`, copy #5 (spent=3412 <= 4200)
            //    is still admitted and heals instead of stranding for 3+ hours!
            tu += 300_000;
            svu.now.set(tu);
            sxu.now.set(tu);
            let n3 = xu
                .node
                .build_sender_key_req_dm(0, vu_id, 3, false, tu, &mut rb)
                .unwrap();
            rf_rx(&mut vu, &svu, &rb[..n3]);
            let mut dropped_third_first = false;
            let f3 = pr6_m9_run_pair(
                &mut vu,
                &svu,
                &mut xu,
                &sxu,
                &mut tu,
                40_000,
                &mut |f| {
                    if pr6_m9_is_ft(f, FrameType::DmData) && !dropped_third_first {
                        dropped_third_first = true;
                        true
                    } else {
                        false
                    }
                },
                &mut |_| false,
            );
            let dm_copies_3 = f3
                .iter()
                .filter(|(_, f)| pr6_m9_is_ft(f, FrameType::DmData))
                .count();
            assert!(
                dm_copies_3 >= 2,
                "{reg}: 3rd honest re-need within 1 h (without repeat_1h) must admit copy #5 (4,265 ms on EU 1%) and heal, got {dm_copies_3}"
            );
            assert!(
                !vu.node.has_pending_reliable_dm_for(&xu_id),
                "{reg}: 3rd honest re-need must heal cleanly via ACK"
            );
        }

        // Group-scoped TX-time refusal: a refused single-shot group-1 copy must NOT cancel an
        // unrelated in-flight reliable recovery reply for group 0.
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x88, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let n0 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n0]);
        let _ = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            3_000,
            &mut |_| true,
            &mut |_| false,
        );
        assert!(
            v.node.has_pending_reliable_dm_for(&x_id),
            "group-0 reliable recovery reply must be in flight"
        );
        // Enqueue a single-shot group-1 recovery reply and exhaust peer cap so group 1 is refused
        // at TX time — group 0's pending reliable DM must survive untouched!
        skd_reply_ledger_record_tx(
            &mut v.skd_reply_ledgers,
            x_id,
            1,
            1,
            777,
            (t / 1_000) as u32,
            4_300,
            false,
            false,
        );
        assert!(v.enqueue_recovery_reply(&[0x55u8; 40], t, "SKD_DM", x_id, 1, false));
        v.drain_tx_queue(t);
        assert!(
            v.node.has_pending_reliable_dm_for(&x_id),
            "TX-time refusal of single-shot group-1 copy must NOT cancel group 0's in-flight reliable reply"
        );
        assert_eq!(
            skd_reply_ledger_inflight_group(&v.skd_reply_ledgers, x_id),
            Some(0),
            "group 0 must remain tracked as the in-flight reliable reply"
        );
    }
}

#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_m9c_two_group_recovery_and_steering_bounds() {
    // --- 2e. H6-2GROUP: honest 2-group recovery heals in < 20 min on EU 1% ---
    {
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x9A, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let x_tag = [x_id[0], x_id[1], x_id[2], x_id[3]];
        let is_dm_x = |f: &[u8]| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
        };
        let t_start = t;
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let n0 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n0]);
        let mut lost = 0usize;
        let f0 = pr6_m9_run_pair(
            &mut v,
            &sv,
            &mut x,
            &sx,
            &mut t,
            120_000,
            &mut |f| {
                if is_dm_x(f) && lost < 2 {
                    lost += 1;
                    true
                } else {
                    false
                }
            },
            &mut |_| false,
        );
        assert_eq!(f0.iter().filter(|(_, f)| is_dm_x(f)).count(), 3);
        let mut first_g1: Option<u64> = None;
        let mut g1_copies = 0usize;
        let mut dropped_g1 = false;
        while first_g1.is_none() && t - t_start < 20 * 60_000 {
            let n1 = x
                .node
                .build_sender_key_req_dm(1, v_id, 3, false, t, &mut rb)
                .unwrap();
            rf_rx(&mut v, &sv, &rb[..n1]);
            let f = pr6_m9_run_pair(
                &mut v,
                &sv,
                &mut x,
                &sx,
                &mut t,
                60_000,
                &mut |fr| {
                    if is_dm_x(fr) && !dropped_g1 {
                        dropped_g1 = true;
                        true
                    } else {
                        false
                    }
                },
                &mut |_| false,
            );
            let c = f.iter().filter(|(_, fr)| is_dm_x(fr)).count();
            g1_copies += c;
            if c > 0 && (g1_copies > 1 || !dropped_g1 || c > 1) {
                if let Some((ts, _)) = f
                    .iter()
                    .filter(|(_, fr)| is_dm_x(fr))
                    .nth(if g1_copies == c { 1 } else { 0 })
                {
                    first_g1 = Some((ts - t_start) / 1_000);
                }
            }
        }
        assert!(
            first_g1.is_some_and(|s| s < 1_200),
            "H6-2GROUP: honest 2-group requester must hear group 1 in < 20 min (got {first_g1:?} s)"
        );
    }

    // --- 2f. SKP-2GW: two-group sliding-window steering bounded across all 4 schedules ---
    type SteeringSched = (&'static str, Vec<(u64, usize, usize)>, u32);
    let scheds: [SteeringSched; 4] = [
        (
            "hand-2g",
            std::vec![
                (0, 0, 1),
                (1800, 1, 1),
                (3590, 0, 3),
                (3602, 1, 3),
                (5412, 0, 3),
                (5480, 0, 3),
                (7212, 1, 3)
            ],
            4_265,
        ),
        (
            "hc-2g",
            std::vec![
                (160, 1, 1),
                (2537, 1, 2),
                (2731, 0, 1),
                (3464, 1, 1),
                (3685, 1, 1),
                (4501, 1, 1),
                (6106, 0, 2),
                (6595, 1, 3),
                (6951, 1, 1),
                (7843, 0, 1),
                (8711, 1, 3),
                (9294, 1, 2)
            ],
            4_265,
        ),
        (
            "hand-1g",
            std::vec![
                (0, 0, 1),
                (3590, 0, 3),
                (3602, 0, 3),
                (3700, 0, 3),
                (7212, 0, 3)
            ],
            3_412,
        ),
        (
            "spam-2g",
            (0..240u64)
                .map(|m| (m * 60 + (m % 2) * 30, (m % 2) as usize, 3))
                .collect(),
            4_265,
        ),
    ];
    for (name, sc, max_air) in &scheds {
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x9B, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let x_tag = [x_id[0], x_id[1], x_id[2], x_id[3]];
        let pre = v.lora_cfg.preamble_syms;
        let since = Cell::new(0usize);
        let k = Cell::new(1usize);
        let mut frames = Vec::new();
        let mut ev = sc.clone();
        ev.sort_unstable();
        let mut idx = 0usize;
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        for sec in 0..(4 * 3_600u64) {
            while idx < ev.len() && ev[idx].0 <= sec {
                since.set(0);
                k.set(ev[idx].2);
                let n = x
                    .node
                    .build_sender_key_req_dm(ev[idx].1, v_id, 3, false, t, &mut rb)
                    .unwrap();
                rf_rx(&mut v, &sv, &rb[..n]);
                idx += 1;
            }
            frames.extend(pr6_m9_run_pair(
                &mut v,
                &sv,
                &mut x,
                &sx,
                &mut t,
                1_000,
                &mut |f| {
                    if FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                        .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
                    {
                        since.set(since.get() + 1);
                    }
                    false
                },
                &mut |f| pr6_m9_is_ft(f, FrameType::AckReceipt) && since.get() != k.get(),
            ));
        }
        let dms: Vec<(u64, u32)> = frames
            .iter()
            .filter(|(_, f)| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
            })
            .map(|(ts, f)| {
                (
                    *ts,
                    kestrel_core::routing::lora_airtime_ms(f.len(), 9, 125.0, 5, pre).unwrap(),
                )
            })
            .collect();
        let mut smax = 0u32;
        for i in 0..dms.len() {
            let mut sum = 0u32;
            for &(ts, a) in &dms[i..] {
                if ts - dms[i].0 < 3_600_000 {
                    sum += a;
                }
            }
            smax = smax.max(sum);
        }
        assert!(
            smax <= *max_air,
            "SKP-2GW {name}: max sliding-hour reply air {smax} ms exceeded bound {max_air} ms"
        );
    }

    // --- 2h. I7-SLOP: sub-second boundary sweep on EU 1% never exceeds 4,265 ms / 5 copies ---
    for off_ms in [0u64, 250, 500, 750, 1_000, 1_250, 1_500] {
        let (mut v, sv, _cv, mut x, sx, _cx, mut t) = pr6_m9_setup_2g(0x6C, "eu868_1");
        let v_id = v.node_id();
        let x_id = x.node_id();
        let x_tag = [x_id[0], x_id[1], x_id[2], x_id[3]];
        let pre = v.lora_cfg.preamble_syms;
        let mut frames = Vec::new();
        let mut rb = [0u8; LORA_MAX_FRAME_LEN];
        let run_ms = |dur: u64,
                      v: &mut BenchApp<_, _, _, _, _, _, _>,
                      x: &mut BenchApp<_, _, _, _, _, _, _>,
                      t: &mut u64,
                      frames: &mut Vec<(u64, Vec<u8>)>| {
            let steps = (dur / 50).max(1);
            for _ in 0..steps {
                *t += 50;
                sv.now.set(*t);
                sx.now.set(*t);
                v.poll();
                x.poll();
                for f in take_tx(&sv) {
                    frames.push((*t, f.clone()));
                    rf_rx(x, &sx, &f);
                }
                for f in take_tx(&sx) {
                    if !pr6_m9_is_ft(&f, FrameType::AckReceipt) {
                        rf_rx(v, &sv, &f);
                    }
                }
            }
        };
        let n1 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n1]);
        run_ms(120_000, &mut v, &mut x, &mut t, &mut frames);
        run_ms(1_900_000 - 120_000, &mut v, &mut x, &mut t, &mut frames);
        let n2 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n2]);
        run_ms(120_000, &mut v, &mut x, &mut t, &mut frames);
        let c1 = frames
            .iter()
            .find(|(_, f)| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
            })
            .map(|(ts, _)| *ts)
            .expect("first reply copy");
        let target = (c1 / 1_000 + 3_600) * 1_000;
        let req_at = target.saturating_sub(1_200) + off_ms;
        if req_at > t {
            run_ms(req_at - t, &mut v, &mut x, &mut t, &mut frames);
        }
        let n3 = x
            .node
            .build_sender_key_req_dm(0, v_id, 3, false, t, &mut rb)
            .unwrap();
        rf_rx(&mut v, &sv, &rb[..n3]);
        run_ms(180_000, &mut v, &mut x, &mut t, &mut frames);
        let dms: Vec<(u64, u32)> = frames
            .iter()
            .filter(|(_, f)| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData && h.dst_tag == x_tag)
            })
            .map(|(ts, f)| {
                (
                    *ts,
                    kestrel_core::routing::lora_airtime_ms(f.len(), 9, 125.0, 5, pre).unwrap(),
                )
            })
            .collect();
        let mut smax = 0u32;
        let mut nmax = 0usize;
        for i in 0..dms.len() {
            let mut sum = 0u32;
            let mut cnt = 0usize;
            for &(ts, a) in &dms[i..] {
                if ts - dms[i].0 < 3_600_000 {
                    sum += a;
                    cnt += 1;
                }
            }
            smax = smax.max(sum);
            nmax = nmax.max(cnt);
        }
        assert!(
            smax <= 4_265 && nmax <= 5,
            "I7-SLOP off={off_ms}ms: whole-second <=3600 window must cap insider at <=4265ms / <=5 copies (got {smax}ms / {nmax} copies)"
        );
    }
}

#[test]
fn item5_skd_reply_ledger_clears_inflight_via_sack_same_epoch_only() {
    let peer = [0x42u8; 8];
    let mut table = [SkdPeerReplyLedger::empty(); 4];
    skd_reply_ledger_record_tx(&mut table, peer, 0, 2, 10, 100, 300, true, true);
    assert!(table[0].inflight_valid);

    let dummy_hdr = FrameHeader {
        hop_limit: 0,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::AckReceipt,
        hop_start: 0,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 3,
        src_id: peer,
        dst_tag: [0; 4],
        epoch: 1,
        seq: 1,
    };

    // Wrong epoch with 0xFFFF SACK MUST NOT clear inflight_valid.
    let wrong_ep_ack = kestrel_core::noise::VerifiedAck {
        header: dummy_hdr,
        acked_epoch: 3,
        acked_seq: 12,
        status_code: 0,
        hops_observed: 0,
        sack_bitmap: 0xFFFF,
    };
    skd_reply_ledger_on_ack(&mut table, peer, &wrong_ep_ack);
    assert!(
        table[0].inflight_valid,
        "cross-epoch SACK must not clear inflight SKD reply"
    );

    // Same epoch with bit 1 set (acked_seq=12, delta=2 => seq 10) clears inflight_valid.
    let matching_sack = kestrel_core::noise::VerifiedAck {
        header: dummy_hdr,
        acked_epoch: 2,
        acked_seq: 12,
        status_code: 0,
        hops_observed: 0,
        sack_bitmap: 1u16 << 1,
    };
    skd_reply_ledger_on_ack(&mut table, peer, &matching_sack);
    assert!(
        !table[0].inflight_valid,
        "same-epoch SACK covering inflight SKD reply seq must clear inflight_valid"
    );
}

#[test]
fn item5_bench_sack_marks_all_cleared_dms_delivered_and_logs_cleared_count() {
    let (mut a, sa) = boot_seed(blake2s_256_parts(&[b"item5-bench-a"]));
    let (mut b, sb) = boot_seed(blake2s_256_parts(&[b"item5-bench-b"]));
    // Drain any boot beacons before sending DMs.
    sa.now.set(1_000);
    sb.now.set(1_000);
    a.poll();
    b.poll();
    sa.tx.borrow_mut().clear();
    sb.tx.borrow_mut().clear();
    let a_id = *a.node.identity().node_id();
    let b_id = *b.node.identity().node_id();
    let (sess_a, sess_b) = {
        let mut ha = kestrel_core::noise::NoiseHandshake::new(
            a.node.identity(),
            b_id,
            *b.node.identity().ed_pub(),
            *b.node.identity().x_pub(),
            true,
            blake2s_256_parts(&[b"item5-b-ea"]),
            None,
        )
        .unwrap();
        let mut hb = kestrel_core::noise::NoiseHandshake::new(
            b.node.identity(),
            a_id,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            blake2s_256_parts(&[b"item5-b-eb"]),
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let mut m2 = [0u8; 255];
        let mut pt = [0u8; 64];
        let n1 = ha.write_msg1(b"", &mut m1).unwrap();
        hb.read_msg1(&m1[..n1], &mut pt).unwrap();
        let (n2, sb_s) = hb.write_msg2(b"", &mut m2).unwrap();
        let (_, sa_s) = ha.read_msg2(&m2[..n2], &mut pt).unwrap();
        (sa_s, sb_s)
    };
    a.node.install_dm_session_at(b_id, sess_a, 1_000).unwrap();
    b.node.install_dm_session_at(a_id, sess_b, 1_000).unwrap();

    let drain_frame = |app: &mut A, sh: &Rc<Sh>, want: FrameType, label: &str| -> Vec<u8> {
        for _ in 0..40 {
            for f in take_tx(sh) {
                if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN).is_ok_and(|h| h.frame_type == want) {
                    return f;
                }
            }
            sh.now.set(sh.now.get() + 50);
            app.poll();
        }
        panic!("expected TX frame ({want:?}): {label}");
    };

    // 1. Send 2 reliable DMs from A to B; deliver both to B, drop ACK #1, deliver ONLY ACK #2
    //    (which carries bit 0 = 1 for DM #1). Both chat entries MUST transition to `ack_state == 2`
    //    and console `[KESTREL ACK_RX]` MUST log `cleared=2`!
    sa.now.set(2_000);
    sb.now.set(2_000);
    assert!(a.send_dm_to(b_id, "first-msg", 2_000));
    let dm1 = drain_frame(&mut a, &sa, FrameType::DmData, "dm1 tx");
    let t_dm2 = sa.now.get() + 100;
    sa.now.set(t_dm2);
    assert!(a.send_dm_to(b_id, "second-msg", t_dm2));
    let dm2 = drain_frame(&mut a, &sa, FrameType::DmData, "dm2 tx");

    assert_eq!(a.chat_count, 2);
    assert_eq!(a.chat_log[0].ack_state, 1);
    assert_eq!(a.chat_log[1].ack_state, 1);

    // Deliver DM #1 to B and DROP ACK #1.
    sb.now.set(2_050);
    rf_rx(&mut b, &sb, &dm1);
    let _dropped_ack1 = drain_frame(&mut b, &sb, FrameType::AckReceipt, "ack1 tx");

    // Deliver DM #2 to B and forward ACK #2 to A.
    sb.now.set(sb.now.get() + 50);
    rf_rx(&mut b, &sb, &dm2);
    let ack2 = drain_frame(&mut b, &sb, FrameType::AckReceipt, "ack2 tx");

    sa.out.borrow_mut().clear();
    sa.now.set(sa.now.get() + 50);
    rf_rx(&mut a, &sa, &ack2);
    assert_eq!(
        a.chat_log[0].ack_state, 2,
        "SACK-cleared DM #1 MUST transition to ack_state == 2"
    );
    assert_eq!(
        a.chat_log[1].ack_state, 2,
        "primary-ACKed DM #2 MUST transition to ack_state == 2"
    );
    let out = sa.out.borrow().clone();
    assert!(
        out.contains("[KESTREL ACK_RX]") && out.contains("cleared=2"),
        "ACK_RX console line must report cleared=2 for 2 SACK-cleared DMs; got: {out}"
    );

    // 2. Gap test: send DM #3, DM #4 (lost), DM #5; deliver DM #3 & DM #5 to B, deliver ONLY ACK #5
    //    -> DM #3 and DM #5 MUST be ack_state == 2 while missing DM #4 MUST stay ack_state == 1!
    let t3 = sa.now.get() + 200;
    sa.now.set(t3);
    assert!(a.send_dm_to(b_id, "gap-3", t3));
    let dm3 = drain_frame(&mut a, &sa, FrameType::DmData, "dm3 tx");
    let t4 = sa.now.get() + 100;
    sa.now.set(t4);
    assert!(a.send_dm_to(b_id, "gap-4-lost", t4));
    let _dm4_lost = drain_frame(&mut a, &sa, FrameType::DmData, "dm4 tx");
    let t5 = sa.now.get() + 100;
    sa.now.set(t5);
    assert!(a.send_dm_to(b_id, "gap-5", t5));
    let dm5 = drain_frame(&mut a, &sa, FrameType::DmData, "dm5 tx");

    sb.now.set(sb.now.get() + 50);
    rf_rx(&mut b, &sb, &dm3);
    let _dropped_ack3 = drain_frame(&mut b, &sb, FrameType::AckReceipt, "ack3 tx");

    sb.now.set(sb.now.get() + 50);
    rf_rx(&mut b, &sb, &dm5);
    let ack5 = drain_frame(&mut b, &sb, FrameType::AckReceipt, "ack5 tx");

    sa.out.borrow_mut().clear();
    sa.now.set(sa.now.get() + 50);
    rf_rx(&mut a, &sa, &ack5);
    assert_eq!(a.chat_log[2].ack_state, 2, "SACKed DM #3 must be delivered");
    assert_eq!(
        a.chat_log[3].ack_state, 1,
        "missing DM #4 MUST remain ack_state == 1 (SENT)"
    );
    assert_eq!(
        a.chat_log[4].ack_state, 2,
        "primary DM #5 must be delivered"
    );
    let out2 = sa.out.borrow().clone();
    assert!(
        out2.contains("[KESTREL ACK_RX]") && out2.contains("cleared=2"),
        "ACK_RX console line must report cleared=2 for gap burst; got: {out2}"
    );
}

#[cfg(feature = "bench-m3-dropper-ack")]
#[test]
fn m3_selective_dropper_forward_and_drop_variants() {
    assert_eq!(BUILD_FLAVOUR, "bench-m3-dropper");
    let (mut a, sa) = boot_seed(blake2s_256_parts(&[b"m3-dropper-a"]));
    let (mut b2, sb2) = boot_seed(blake2s_256_parts(&[b"m3-dropper-b2"]));
    let (mut c, sc) = boot_seed(blake2s_256_parts(&[b"m3-dropper-c"]));
    assert!(
        sb2.out
            .borrow()
            .contains("BENCH-ONLY M3 SELECTIVE-DROPPER ACTIVE"),
        "dropper boot banner must be printed"
    );

    sa.now.set(1_000);
    sb2.now.set(1_000);
    sc.now.set(1_000);
    a.poll();
    b2.poll();
    c.poll();
    sa.tx.borrow_mut().clear();
    sb2.tx.borrow_mut().clear();
    sc.tx.borrow_mut().clear();

    let a_id = *a.node.identity().node_id();
    let c_id = *c.node.identity().node_id();
    let b2_handle = node_handle(b2.node.identity().node_id());
    let (sess_a, sess_c) = {
        let mut ha = kestrel_core::noise::NoiseHandshake::new(
            a.node.identity(),
            c_id,
            *c.node.identity().ed_pub(),
            *c.node.identity().x_pub(),
            true,
            blake2s_256_parts(&[b"m3-ea"]),
            None,
        )
        .unwrap();
        let mut hc = kestrel_core::noise::NoiseHandshake::new(
            c.node.identity(),
            a_id,
            *a.node.identity().ed_pub(),
            *a.node.identity().x_pub(),
            false,
            blake2s_256_parts(&[b"m3-ec"]),
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let mut m2 = [0u8; 255];
        let mut pt = [0u8; 64];
        let n1 = ha.write_msg1(b"", &mut m1).unwrap();
        hc.read_msg1(&m1[..n1], &mut pt).unwrap();
        let (n2, sc_s) = hc.write_msg2(b"", &mut m2).unwrap();
        let (_, sa_s) = ha.read_msg2(&m2[..n2], &mut pt).unwrap();
        (sa_s, sc_s)
    };
    a.node.install_dm_session_at(c_id, sess_a, 1_000).unwrap();
    c.node.install_dm_session_at(a_id, sess_c, 1_000).unwrap();

    let drain_frame = |app: &mut A, sh: &Rc<Sh>, want: FrameType, label: &str| -> Vec<u8> {
        for _ in 0..40 {
            for f in take_tx(sh) {
                if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN).is_ok_and(|h| h.frame_type == want) {
                    return f;
                }
            }
            sh.now.set(sh.now.get() + 50);
            app.poll();
        }
        panic!("expected TX frame ({want:?}): {label}");
    };

    // 1. Flooded DM_DATA (next_hop = 0) -> B2 queues relay with minimal jitter (delay_ms = 0).
    sa.now.set(2_000);
    assert!(a.send_dm_to(c_id, "m3-flood-dm", 2_000));
    let dm_flood = drain_frame(&mut a, &sa, FrameType::DmData, "dm_flood");

    b2.tx_queue.iter_mut().for_each(|s| s.used = false);
    sb2.tx.borrow_mut().clear();
    sb2.out.borrow_mut().clear();
    sb2.now.set(2_050);
    rf_rx(&mut b2, &sb2, &dm_flood);
    assert!(
        sb2.out
            .borrow()
            .contains("[KESTREL RELAY_QUEUE] type=DmData")
            && sb2.out.borrow().contains("delay_ms=0"),
        "B2 must forward flooded DM_DATA at minimal jitter (delay_ms=0); out={}",
        sb2.out.borrow()
    );
    let dm_relayed = drain_frame(&mut b2, &sb2, FrameType::DmData, "dm_relayed");
    sc.now.set(2_100);
    rf_rx(&mut c, &sc, &dm_relayed);
    let ack_flood = drain_frame(&mut c, &sc, FrameType::AckReceipt, "ack_flood");

    // Directed ACK_RECEIPT (next_hop = b2_handle) MUST be dropped in both variants (a) and (b).
    let mut ack_directed = ack_flood;
    ack_directed[2..4].copy_from_slice(&b2_handle.to_le_bytes());
    b2.tx_queue.iter_mut().for_each(|s| s.used = false);
    sb2.tx.borrow_mut().clear();
    sb2.out.borrow_mut().clear();
    sb2.now.set(2_200);
    rf_rx(&mut b2, &sb2, &ack_directed);
    assert!(
        b2.tx_queue.iter().all(|s| !s.used || s.tag != "RELAY") && sb2.tx.borrow().is_empty(),
        "directed ACK_RECEIPT must be dropped by M3 dropper"
    );
    assert!(
        sb2.out
            .borrow()
            .contains("[KESTREL M3_DROPPER] dropped_directed type=AckReceipt"),
        "dropper must log AckReceipt drop"
    );

    // Flooded ACK_RECEIPT (next_hop = 0) with fresh seq MUST NOT be dropped.
    sa.now.set(3_000);
    assert!(a.send_dm_to(c_id, "m3-flood-ack-check", 3_000));
    let mut dm2_1hop = drain_frame(&mut a, &sa, FrameType::DmData, "dm2");
    dm2_1hop[0] = 2; // decrement hop_limit 3 -> 2 so C emits 1-hop flood ACK
    sc.now.set(3_050);
    rf_rx(&mut c, &sc, &dm2_1hop);
    let ack_flood2 = drain_frame(&mut c, &sc, FrameType::AckReceipt, "ack_flood2");
    assert_eq!(
        FrameHeader::decode(&ack_flood2, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );
    b2.tx_queue.iter_mut().for_each(|s| s.used = false);
    sb2.out.borrow_mut().clear();
    sb2.now.set(3_100);
    rf_rx(&mut b2, &sb2, &ack_flood2);
    assert!(
        b2.tx_queue.iter().any(|s| s.used && s.tag == "RELAY"),
        "flooded ACK_RECEIPT (next_hop=0) must NOT be dropped by directed dropper"
    );

    // 3. Directed DM_DATA (next_hop = b2_handle): relayed in variant (a), dropped in variant (b).
    sa.now.set(4_000);
    assert!(a.send_dm_to(c_id, "m3-dir-dm", 4_000));
    let mut dm_dir = drain_frame(&mut a, &sa, FrameType::DmData, "dm_dir");
    dm_dir[2..4].copy_from_slice(&b2_handle.to_le_bytes());
    b2.tx_queue.iter_mut().for_each(|s| s.used = false);
    sb2.tx.borrow_mut().clear();
    sb2.out.borrow_mut().clear();
    sb2.now.set(4_050);
    rf_rx(&mut b2, &sb2, &dm_dir);
    if cfg!(feature = "bench-m3-dropper-ack-dm") {
        assert!(
            b2.tx_queue.iter().all(|s| !s.used || s.tag != "RELAY") && sb2.tx.borrow().is_empty(),
            "variant (b) must drop directed DM_DATA"
        );
        assert!(
            sb2.out
                .borrow()
                .contains("[KESTREL M3_DROPPER] dropped_directed type=DmData"),
            "variant (b) must log DmData drop"
        );
    } else {
        assert!(
            b2.tx_queue.iter().any(|s| s.used && s.tag == "RELAY"),
            "variant (a) must NOT drop directed DM_DATA"
        );
    }
}
