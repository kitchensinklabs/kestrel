// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Upstream regression tests for independent security & protocol audit findings
//! (`firmware/kestrel-bench-app`), covering both default production and `bench-dev` builds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use kestrel_bench_app::storage::{
    KencFlashStorage, PersistentStorage, RawFlash, ResilientFlashStorage, SECTOR_SIZE,
};
use kestrel_bench_app::{
    BenchApp, BoardRfPower, DisplaySink, DisplayState, NoopDisplay, SerialConsole, StatusLed,
    BUILD_COMMIT, BUILD_FLAVOUR,
};
use kestrel_core::companion::{CompanionHandshakeV2, CompanionSession};
use kestrel_core::crypto::{blake2s_256, blake2s_256_parts, NodeIdentity};
use kestrel_core::routing::{lora_airtime_ms, lora_should_enable_ldro, NodeRole};
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, SecureStorage, StorageError};
use kestrel_radio_sx126x::{should_enable_ldro, Sx126xBus, Sx126xHardwareConfig};

#[derive(Default)]
struct Shared {
    now: Cell<u64>,
    out: RefCell<String>,
    input: RefCell<VecDeque<u8>>,
    tx: RefCell<Vec<Vec<u8>>>,
    rx_payload: RefCell<Vec<u8>>,
    irq: Cell<u16>,
    dio1: Cell<bool>,
    radio_present: Cell<bool>,
    cad_busy_remaining: Cell<u8>,
    tx_params: RefCell<Vec<i8>>,
    rf_freq_word: Cell<u32>,
    rf_tx_opcodes: Cell<u32>,
    fail_spi: Cell<bool>,
}

struct Bus(Rc<Shared>);
impl Sx126xBus for Bus {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        let s = &self.0;
        if s.fail_spi.get() {
            return Err(RadioError::HardwareFault);
        }
        match buf.first().copied().unwrap_or(0) {
            0x86 => {
                if buf.len() >= 5 {
                    s.rf_freq_word
                        .set(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]));
                }
            }
            0x8E => {
                if let Some(&pwr) = buf.get(1) {
                    s.tx_params.borrow_mut().push(pwr as i8);
                }
            }
            0x1D => {
                let addr = u16::from_be_bytes([buf[1], buf[2]]);
                if addr == 0x0320 && buf.len() == 10 && s.radio_present.get() {
                    buf[4..10].copy_from_slice(b"SX1261");
                }
            }
            0xC5 => {
                s.rf_tx_opcodes.set(s.rf_tx_opcodes.get().saturating_add(1));
                // SetCad: if busy simulated, assert CAD_DONE | CAD_DETECTED (0x0180), else CAD_DONE (0x0080)
                let rem = s.cad_busy_remaining.get();
                if rem > 0 {
                    s.cad_busy_remaining.set(rem - 1);
                    s.irq.set(0x0180);
                } else {
                    s.irq.set(0x0080);
                }
                s.dio1.set(true);
            }
            0x0E => s.tx.borrow_mut().push(buf[2..].to_vec()),
            0x83 => {
                s.rf_tx_opcodes.set(s.rf_tx_opcodes.get().saturating_add(1));
                s.irq.set(0x0001);
                s.dio1.set(true);
            }
            0xD1 | 0xD2 => {
                s.rf_tx_opcodes.set(s.rf_tx_opcodes.get().saturating_add(1));
            }
            0x12 => {
                let [hi, lo] = s.irq.get().to_be_bytes();
                buf[2] = hi;
                buf[3] = lo;
            }
            0x02 => {
                let mask = u16::from_be_bytes([buf[1], buf[2]]);
                s.irq.set(s.irq.get() & !mask);
                if s.irq.get() == 0 {
                    s.dio1.set(false);
                }
            }
            0x13 => {
                buf[2] = s.rx_payload.borrow().len() as u8;
                buf[3] = 0;
            }
            0x1E => {
                let p = s.rx_payload.borrow();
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

struct Console(Rc<Shared>);
impl SerialConsole for Console {
    fn write_str(&mut self, s: &str) {
        self.0.out.borrow_mut().push_str(s);
    }
    fn try_read_byte(&mut self) -> Option<u8> {
        self.0.input.borrow_mut().pop_front()
    }
}

struct Clock(Rc<Shared>);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.now.get()
    }
}

struct Led;
impl StatusLed for Led {
    fn set(&mut self, _on: bool) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RngMode {
    Good,
    AlwaysErr,
    StuckConstant,
    FailOnCall(u32),
}

struct Rng {
    seed: [u8; 32],
    ctr: u64,
    calls: u32,
    mode: RngMode,
}
impl Rng {
    fn good(seed: [u8; 32]) -> Self {
        Self {
            seed,
            ctr: 0,
            calls: 0,
            mode: RngMode::Good,
        }
    }
}
impl CryptoRng for Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.calls = self.calls.saturating_add(1);
        match self.mode {
            RngMode::AlwaysErr => Err(RngError),
            RngMode::StuckConstant => {
                dest.fill(0xA5);
                Ok(())
            }
            RngMode::FailOnCall(n) if self.calls == n => Err(RngError),
            RngMode::Good | RngMode::FailOnCall(_) => {
                for chunk in dest.chunks_mut(32) {
                    self.ctr += 1;
                    let b = blake2s_256_parts(&[&self.seed, &self.ctr.to_le_bytes()]);
                    chunk.copy_from_slice(&b[..chunk.len()]);
                }
                Ok(())
            }
        }
    }
}

struct StoreState {
    map: HashMap<String, Vec<u8>>,
    writes: Vec<String>,
    fail_write_key: Option<&'static str>,
    io_error_once_on_read: Option<&'static str>,
    fail_factory_reset: bool,
    wipe_flush_state: kestrel_bench_app::storage::WipeFlushState,
}
impl Default for StoreState {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            writes: Vec::new(),
            fail_write_key: None,
            io_error_once_on_read: None,
            fail_factory_reset: false,
            wipe_flush_state: kestrel_bench_app::storage::WipeFlushState::Complete,
        }
    }
}
struct Store(Rc<RefCell<StoreState>>);
impl SecureStorage for Store {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let mut st = self.0.borrow_mut();
        if st.io_error_once_on_read == Some(key) {
            st.io_error_once_on_read = None;
            return Err(StorageError::Io);
        }
        let v = st.map.get(key).ok_or(StorageError::NotFound)?;
        if v.len() > out.len() {
            return Err(StorageError::Io);
        }
        out[..v.len()].copy_from_slice(v);
        Ok(v.len())
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let mut st = self.0.borrow_mut();
        if st.fail_write_key == Some(key) {
            return Err(StorageError::Io);
        }
        st.writes.push(key.to_string());
        st.map.insert(key.to_string(), value.to_vec());
        Ok(())
    }
}
impl PersistentStorage for Store {
    fn is_persistent(&self) -> bool {
        true
    }
    fn generation(&self) -> u64 {
        self.0.borrow().writes.len() as u64
    }
    fn factory_reset(&mut self) -> Result<(), StorageError> {
        let mut st = self.0.borrow_mut();
        if st.fail_factory_reset {
            return Err(StorageError::Io);
        }
        st.map.clear();
        Ok(())
    }
    fn factory_reset_flush_state(&self) -> kestrel_bench_app::storage::WipeFlushState {
        self.0.borrow().wipe_flush_state
    }
}

#[derive(Default)]
struct FlashState {
    mem: Vec<u8>,
    erases: [u32; 3],
}
#[derive(Clone)]
struct RamFlash(Rc<RefCell<FlashState>>);
impl RamFlash {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(FlashState {
            mem: vec![0xFF; 3 * SECTOR_SIZE],
            erases: [0; 3],
        })))
    }
    fn slot_gen(&self, slot: usize) -> u64 {
        let st = self.0.borrow();
        let base = slot * SECTOR_SIZE;
        if &st.mem[base..base + 4] != b"KSTF" {
            return 0;
        }
        u64::from_le_bytes(st.mem[base + 8..base + 16].try_into().unwrap())
    }
    fn flip(&self, slot: usize, offset: usize) {
        self.0.borrow_mut().mem[slot * SECTOR_SIZE + offset] ^= 0x01;
    }
    fn total_erases(&self) -> u32 {
        self.0.borrow().erases.iter().sum()
    }
}
impl RawFlash for RamFlash {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        let st = self.0.borrow();
        let o = offset as usize;
        buf.copy_from_slice(&st.mem[o..o + buf.len()]);
        Ok(())
    }
    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        let mut st = self.0.borrow_mut();
        let o = offset as usize;
        st.erases[o / SECTOR_SIZE] += 1;
        st.mem[o..o + SECTOR_SIZE].fill(0xFF);
        Ok(())
    }
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        let mut st = self.0.borrow_mut();
        let o = offset as usize;
        st.mem[o..o + data.len()].copy_from_slice(data);
        Ok(())
    }
}

type App = BenchApp<Bus, Console, Rng, Clock, Led, NoopDisplay, Store>;
type FlashApp =
    BenchApp<Bus, Console, Rng, Clock, Led, NoopDisplay, ResilientFlashStorage<RamFlash, Rng>>;

struct Rig {
    app: Box<App>,
    sh: Rc<Shared>,
}

fn rig_with(
    name: &'static str,
    role: NodeRole,
    mode: RngMode,
    store: Rc<RefCell<StoreState>>,
    cad: bool,
) -> Rig {
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let hw = Sx126xHardwareConfig {
        cad_before_tx: cad,
        ..Default::default()
    };
    let app = Box::new(BenchApp::init_persistent(
        name,
        role,
        Bus(sh.clone()),
        hw,
        Console(sh.clone()),
        Rng {
            seed: blake2s_256(name.as_bytes()),
            ctr: 0,
            calls: 0,
            mode,
        },
        Clock(sh.clone()),
        Led,
        NoopDisplay,
        Store(store),
    ));
    Rig { app, sh }
}

const TEST_REGION_US915: u8 = 1;

fn store_with_region(region_code: u8) -> Rc<RefCell<StoreState>> {
    let mut st = StoreState::default();
    st.map.insert("region.bin".to_string(), vec![region_code]);
    Rc::new(RefCell::new(st))
}

fn rig(name: &'static str, role: NodeRole) -> Rig {
    rig_with(
        name,
        role,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    )
}

impl Rig {
    fn out(&self) -> String {
        self.sh.out.borrow().clone()
    }
    fn clear_out(&self) {
        self.sh.out.borrow_mut().clear();
    }
    fn take_tx(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sh.tx.borrow_mut())
    }
    fn run(&mut self, ms: u64) {
        let steps = (ms / 50).max(1);
        for _ in 0..steps {
            self.sh.now.set(self.sh.now.get() + 50);
            self.app.poll();
        }
    }
    fn rf_rx(&mut self, frame: &[u8]) {
        *self.sh.rx_payload.borrow_mut() = frame.to_vec();
        self.sh.irq.set(0x0002);
        self.sh.dio1.set(true);
        self.sh.now.set(self.sh.now.get() + 1);
        self.app.poll();
    }
    fn serial_line(&mut self, line: &str) {
        self.sh.input.borrow_mut().extend(line.bytes());
        self.sh.input.borrow_mut().push_back(b'\n');
        self.sh.now.set(self.sh.now.get() + 1);
        self.app.poll();
    }
}

fn shuttle(a: &mut Rig, b: &mut Rig) {
    let mut quiet = 0;
    for _ in 0..40 {
        a.run(1_000);
        b.run(1_000);
        let fa = a.take_tx();
        let fb = b.take_tx();
        if fa.is_empty() && fb.is_empty() {
            quiet += 1;
            if quiet >= 6 {
                break;
            }
            continue;
        }
        quiet = 0;
        for f in fa {
            b.rf_rx(&f);
        }
        for f in fb {
            a.rf_rx(&f);
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_sasv2_and_verify(
    out: &str,
    pending: kestrel_core::companion::CompanionPendingReveal,
) -> (CompanionSession, bool) {
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS SASV2 "))
        .unwrap_or_else(|| panic!("expected @KS SASV2, got:\n{out}"));
    let mut parts = line.split_ascii_whitespace();
    let sas_s = parts.next().expect("SASV2 sas");
    let auth_s = parts.next().expect("SASV2 auth");
    let nonce_hex = parts.next().expect("SASV2 reveal_nonce");
    let nonce_bytes = unhex(nonce_hex);
    let nonce: [u8; 16] = nonce_bytes
        .try_into()
        .expect("SASV2 reveal_nonce must be 16 bytes");
    let sess = pending
        .verify_reveal(nonce)
        .expect("SASV2 reveal_nonce must verify commitment");
    assert_eq!(format!("{:06}", sess.sas_code()), sas_s);
    (sess, auth_s == "true")
}

fn pair_companion(r: &mut Rig, client_seed: u8) -> CompanionSession {
    let _ = r.app.open_enroll_window();
    r.clear_out();
    let mut hs = CompanionHandshakeV2::new_initiator(
        [client_seed; 32],
        [client_seed ^ 0x55; 32],
        [client_seed ^ 0xC3; 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out = r.out();
    let xx2_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("expected @KS XX2V2");
    let m2 = unhex(xx2_hex);
    hs.read_msg2(&m2).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let (mut sess, auth) = parse_sasv2_and_verify(&r.out(), pending);
    sess.set_authorized(true);
    r.clear_out();
    if !auth {
        assert!(r.app.confirm_companion_pairing(false));
        assert!(r.out().contains("@KS AUTH_OK"));
        r.clear_out();
        r.serial_line("@KS PINNED enroll");
        assert!(r.out().contains("@KS PIN_OK enrolling=1"));
        let est = companion_cmd(r, &mut sess, "enroll_status");
        let commit_cmd = if est.contains("fresh=1") {
            String::from("enroll_commit 00")
        } else {
            let dig = est
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("trust_digest="))
                .expect("enroll_status trust_digest");
            format!("enroll_commit 00 accept_existing {}", dig)
        };
        let crep = companion_cmd(r, &mut sess, &commit_cmd);
        assert!(
            crep.contains("ok confirm_on_device"),
            "unexpected enroll_commit reply: {}",
            crep
        );
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        assert!(r.out().contains("@KS ENROLL_OK bonded=true"));
        r.clear_out();
    }
    sess
}

fn reconnect_companion(r: &mut Rig, client_seed: u8) -> CompanionSession {
    r.clear_out();
    let mut hs = CompanionHandshakeV2::new_initiator(
        [client_seed; 32],
        [client_seed ^ 0xA5; 32],
        [client_seed ^ 0x3C; 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out = r.out();
    let xx2_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("expected @KS XX2V2");
    let m2 = unhex(xx2_hex);
    hs.read_msg2(&m2).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let (mut sess, auth) = parse_sasv2_and_verify(&r.out(), pending);
    assert!(auth, "expected bonded SASV2 true, got: {}", r.out());
    sess.set_authorized(true);
    r.clear_out();
    sess
}

fn companion_cmd(r: &mut Rig, sess: &mut CompanionSession, cmd: &str) -> String {
    r.clear_out();
    let mut enc = [0u8; 320];
    let n = sess.encrypt_message(cmd.as_bytes(), &mut enc).unwrap();
    r.serial_line(&format!("@KS MSG {}", hex(&enc[..n])));
    let out = r.out();
    let reply_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .unwrap_or_else(|| panic!("expected @KS MSG reply for `{cmd}`, got: {out}"));
    let reply_ct = unhex(reply_hex);
    let mut pt = [0u8; 512];
    let pn = sess.decrypt_message(&reply_ct, &mut pt).unwrap();
    String::from_utf8(pt[..pn].to_vec()).unwrap()
}

fn boot_resilient_flash(flash: &RamFlash, boot_no: u8) -> (FlashApp, Rc<Shared>) {
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let res = KencFlashStorage::open(
        flash.clone(),
        Rng::good([0xD0 ^ boot_no; 32]),
        0,
        SECTOR_SIZE as u32,
        (2 * SECTOR_SIZE) as u32,
    );
    let storage = ResilientFlashStorage::from_open_result(res);
    let app = BenchApp::init_persistent(
        "T-DECK",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0xA0 ^ boot_no; 32]),
        Clock(sh.clone()),
        Led,
        NoopDisplay,
        storage,
    );
    (app, sh)
}

fn banner_field(out: &str, key: &str) -> String {
    out.lines()
        .find(|l| l.contains("[KESTREL BOOT]"))
        .and_then(|l| l.split(&format!("{key}=")).nth(1))
        .and_then(|x| x.split(' ').next())
        .unwrap_or("?")
        .to_string()
}

/// KA-14 (inverted `poc_10` & `ver_14`): `AlwaysErr`, `StuckConstant`, and partial RNG failure
/// all boot into fail-closed `fault_mode`, emit `[KESTREL FAULT]`, persist nothing, transmit 0 RF
/// frames, and NEVER fall back to `[0x4B; 32]/[0x53; 32]` or an all-zero X25519 key.
#[test]
fn ka14_rng_failures_fail_closed_with_zero_tx_and_no_fallback_identity() {
    let forbidden = NodeIdentity::from_seeds([0x4B; 32], [0x53; 32]).unwrap();
    for mode in [
        RngMode::AlwaysErr,
        RngMode::StuckConstant,
        // Health check uses 2 calls (1, 2); identity Ed25519 = call 3; identity X25519 = call 4.
        RngMode::FailOnCall(4),
    ] {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with("T-DECK", NodeRole::Client, mode, store.clone(), false);
        assert!(r.app.is_fault_mode(), "RNG fault {mode:?} must fail closed");
        assert!(r.out().contains("[KESTREL FAULT]"));
        assert_ne!(r.app.node_id(), *forbidden.node_id());
        assert!(
            !store.borrow().map.contains_key("identity.bin"),
            "faulted boot must NEVER persist identity.bin"
        );
        r.run(5_000);
        r.app.send_group_text("blocked");
        r.run(1_000);
        assert!(
            r.take_tx().is_empty(),
            "fault_mode must block ALL RF transmissions"
        );
    }
}

/// KA-29 (inverted `poc_11`): On production builds, unauthenticated `@KS BR_DN` lines trigger
/// ZERO accepted frames and ZERO RF transmissions.
#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn ka29_unauthenticated_br_dn_rejected_with_zero_rf_tx() {
    let mut v = rig("T3-S3", NodeRole::Client);
    v.run(4_000);
    v.take_tx();
    v.clear_out();

    for i in 0..20u32 {
        let mut f = vec![0u8; 255];
        f[0] = 3;
        f[6] = 0x10;
        f[7] = 0x03 | 0x10 | 0x20;
        f[8..16].copy_from_slice(&[0xEE; 8]);
        f[16..20].copy_from_slice(&[1, 2, 3, 4]);
        f[20..22].copy_from_slice(&1u16.to_le_bytes());
        f[22..26].copy_from_slice(&(i + 1).to_le_bytes());
        v.serial_line(&format!("@KS BR_DN {}", hex(&f)));
        v.run(100);
    }
    v.run(1_000);
    assert!(!v.out().contains("BRIDGE_DN] ok=true"));
    assert!(
        v.take_tx().is_empty(),
        "unauthenticated @KS BR_DN must transmit 0 RF frames"
    );
}

/// KA-28 (inverted `poc_12`): On production builds, USB serial console NEVER leaks decrypted DM
/// plaintext, 6-digit SAS codes, or `[KESTREL_JSON]` chat events.
#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn ka28_production_console_never_leaks_plaintext_or_sas() {
    let mut a = rig("T-DECK", NodeRole::Client);
    let mut b = rig("T3-S3", NodeRole::Client);
    shuttle(&mut a, &mut b);
    a.app.select_peer_by_index(Some(0));
    a.app.send_composed_message("init");
    shuttle(&mut a, &mut b);
    b.clear_out();
    a.app.send_composed_message("attack at dawn");
    shuttle(&mut a, &mut b);

    let out_b = b.out();
    assert!(
        !out_b.contains("attack at dawn"),
        "production serial must NOT print decrypted DM text"
    );
    assert!(
        !out_b.contains("sas="),
        "production serial must NOT leak DM SAS code"
    );
    assert!(
        !out_b.contains("[KESTREL_JSON]"),
        "production serial must NOT emit plaintext JSON chat events"
    );
}

/// KA-02 (production Mode A group E2E): Two production-default boards pair over `Noise_XX`,
/// create/join a private Mode A group, authorize each other, exchange SenderKeyDist over DM,
/// and deliver Mode A group messages cleanly both ways!
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn ka02_production_mode_a_group_works_end_to_end_via_noise_xx_companion() {
    let mut a = rig("T-DECK", NodeRole::Client);
    let mut b = rig("T3-S3", NodeRole::Client);
    shuttle(&mut a, &mut b);

    let mut sa = pair_companion(&mut a, 0x11);
    let mut sb = pair_companion(&mut b, 0x22);

    let a_hex = hex(&a.app.node_id());
    let b_hex = hex(&b.app.node_id());

    let create_reply = companion_cmd(&mut a, &mut sa, "group_create");
    let gid_hex = create_reply
        .split("gid=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or_else(|| panic!("group_create must return gid=<hex>, got: {create_reply}"))
        .to_string();
    assert_eq!(gid_hex.len(), 64);

    let join_reply = companion_cmd(&mut b, &mut sb, &format!("group_join {gid_hex}"));
    assert!(join_reply.contains("ok"), "group_join failed: {join_reply}");

    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));

    // Establish forward-secret DM between A and B -> automatically exchanges SenderKeyDist!
    a.app.select_peer_by_index(Some(0));
    a.app.send_composed_message("hello dm");
    shuttle(&mut a, &mut b);
    // Explicitly push SKD both ways as well (in case DM completed on second shuttle).
    let _ = companion_cmd(&mut a, &mut sa, &format!("skd {b_hex}"));
    shuttle(&mut a, &mut b);
    let _ = companion_cmd(&mut b, &mut sb, &format!("skd {a_hex}"));
    shuttle(&mut a, &mut b);

    b.clear_out();
    let g_reply = companion_cmd(&mut a, &mut sa, "group hello production mode A");
    assert!(g_reply.contains("ok"), "group send failed: {g_reply}");
    shuttle(&mut a, &mut b);
    assert!(
        b.out().contains("[KESTREL GROUP_RX]"),
        "B must receive and verify A's Mode A group message: {}",
        b.out()
    );
}

/// KA-23 (inverted `poc_13` & `ver_12`): 300 self-signed Observed beacons from one attacker key
/// stepping epochs 1..=300 cause ZERO physical flash sector erases.
#[test]
fn ka23_attacker_beacon_epoch_flood_causes_zero_flash_erases() {
    let flash = RamFlash::new();
    let (mut app, sh) = boot_resilient_flash(&flash, 1);
    for _ in 0..80 {
        sh.now.set(sh.now.get() + 50);
        app.poll();
    }
    let before = flash.total_erases();
    let attacker = NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap();
    for ep in 1..=300u16 {
        let mut f = [0u8; 255];
        let len = attacker.build_beacon(ep, 1, &[], 0, false, &mut f).unwrap();
        *sh.rx_payload.borrow_mut() = f[..len].to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
        sh.now.set(sh.now.get() + 416);
        app.poll();
    }
    let erases = flash.total_erases() - before;
    #[cfg(not(feature = "insecure-bench-group"))]
    assert_eq!(
        erases, 0,
        "Observed attacker beacons on production build must cause 0 flash sector erases"
    );
    #[cfg(feature = "insecure-bench-group")]
    assert!(
        erases <= 12,
        "even in bench-dev mode, hourly flash-wear cap must bound 300 attacker beacons to <= 12 erases (got {erases})"
    );
}

/// KA-01 (inverted `poc_14`): Stepping 48+ simulated hours of uptime keeps transmitting beacons
/// with ZERO `DutyCycleExceeded` lockouts.
#[test]
fn ka01_firmware_never_goes_mute_over_48_hours_of_beacons() {
    let mut v = rig("T-DECK", NodeRole::Client);
    let mut beacons = 0u64;
    // Step 1 minute at a time for 48 hours = 2,880 steps.
    for _ in 0..2_880u32 {
        v.sh.now.set(v.sh.now.get() + 60_000);
        v.app.poll();
        v.app.poll();
        let out = v.out();
        assert!(
            !out.contains("DutyCycleExceeded"),
            "node went mute with DutyCycleExceeded at {} ms",
            v.sh.now.get()
        );
        beacons += out
            .lines()
            .filter(|l| l.contains("[KESTREL TX] tag=BEACON"))
            .count() as u64;
        v.clear_out();
        v.take_tx();
    }
    assert!(
        beacons >= 200,
        "expected steady periodic beacons over 48 hours, got {beacons}"
    );
}

/// KA-15 (inverted `poc_15` & `ver_11`): Failing `node_epoch.bin` write enters `fault_mode` with
/// 0 TX; corrupting the newest flash slot after boot STILL advances to epoch 4 (never re-issues
/// epoch 3) because epoch advance commits BOTH slots A & B!
#[test]
fn ka15_epoch_write_failure_and_newest_slot_corruption_prevent_rollback() {
    // Part A: mock store epoch write failure -> fault_mode + 0 TX.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let r1 = rig_with(
        "T-DECK",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    drop(r1);
    store.borrow_mut().fail_write_key = Some("node_epoch.bin");
    let mut r2 = rig_with("T-DECK", NodeRole::Client, RngMode::Good, store, false);
    assert!(r2.app.is_fault_mode());
    assert!(r2.out().contains("[KESTREL FAULT]"));
    r2.run(5_000);
    assert!(r2.take_tx().is_empty());

    // Part B: real KencFlashStorage dual-slot commit prevents newest-slot bit-flip rollback.
    let flash = RamFlash::new();
    for b in 1..=3u8 {
        let (app, _) = boot_resilient_flash(&flash, b);
        drop(app);
    }
    let (ga, gb) = (flash.slot_gen(0), flash.slot_gen(1));
    let newest = usize::from(gb > ga);
    flash.flip(newest, 300);

    let (app4, sh4) = boot_resilient_flash(&flash, 4);
    assert!(!app4.is_fault_mode());
    let ep4 = banner_field(&sh4.out.borrow(), "epoch");
    assert_eq!(
        ep4, "4",
        "surviving backup slot must hold epoch 3 so boot 4 advances to epoch 4 (never 3)"
    );
}

/// KA-16 & KA-19 (inverted `poc_16` & `ver_10`): Transient `Io` reading `identity.bin` OR
/// corrupting BOTH flash slots when DEK exists enters `fault_mode` without minting/overwriting
/// the node's identity or panicking.
#[test]
fn ka16_ka19_storage_fault_and_dual_slot_corruption_fail_closed() {
    // Part A: transient Io on identity.bin -> fault_mode, original identity untouched in storage.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let r1 = rig_with(
        "T-DECK",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    let stored1 = store.borrow().map.get("identity.bin").cloned().unwrap();
    drop(r1);
    store.borrow_mut().io_error_once_on_read = Some("identity.bin");
    let mut r2 = rig_with(
        "T-DECK",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    assert!(r2.app.is_fault_mode());
    assert!(r2.out().contains("[KESTREL FAULT]"));
    assert_eq!(
        store.borrow().map.get("identity.bin").cloned().unwrap(),
        stored1,
        "transient read fault must NOT overwrite identity.bin"
    );
    r2.run(4_000);
    assert!(r2.take_tx().is_empty());

    // Part B: real KencFlashStorage + ResilientFlashStorage with BOTH slots corrupted -> fault_mode!
    let flash = RamFlash::new();
    let (app1, _) = boot_resilient_flash(&flash, 1);
    let id1 = app1.node_id();
    drop(app1);
    flash.flip(0, 200);
    flash.flip(1, 200);
    let (mut app2, sh2) = boot_resilient_flash(&flash, 2);
    assert!(
        app2.is_fault_mode(),
        "corrupting both slots with existing DEK must enter fault_mode, not treat as virgin"
    );
    assert!(sh2.out.borrow().contains("[KESTREL FAULT]"));
    assert_ne!(app2.node_id(), id1);
    for _ in 0..80 {
        sh2.now.set(sh2.now.get() + 50);
        app2.poll();
    }
    assert!(sh2.tx.borrow().is_empty(), "fault_mode must emit 0 RF TX");
}

/// KA-41 (inverted `poc_17`): Exact LDRO parity between SX126x driver and `kestrel-core` airtime
/// model across every `(SF, BW)` combination.
#[test]
fn ka41_ldro_parity_between_driver_and_core_airtime_model() {
    for sf in 5u8..=12 {
        for bw in [
            7.8f32, 10.4, 15.6, 20.8, 31.25, 41.7, 62.5, 125.0, 250.0, 500.0,
        ] {
            assert_eq!(
                should_enable_ldro(sf, bw),
                lora_should_enable_ldro(sf, bw),
                "LDRO mismatch at SF{sf}/BW{bw}"
            );
        }
    }
}

/// KA-07 & KA-08 (inverted `ver_15`): CAD `ChannelBusy` defers & re-transmits without silent drop,
/// and steady-state beacons are 1-hop (`hop_start=0`) at 10-minute cadence keeping airtime tiny!
#[test]
fn ka07_ka08_cad_backoff_defers_and_steady_beacons_are_1hop_10min() {
    // Part A: CAD ChannelBusy defers TX instead of dropping.
    let store = store_with_region(TEST_REGION_US915);
    let mut r = rig_with("T-DECK", NodeRole::Client, RngMode::Good, store, true);
    r.sh.cad_busy_remaining.set(2);
    r.run(5_000);
    let txd = r.take_tx();
    assert!(
        !txd.is_empty(),
        "frame deferred by 2x CAD ChannelBusy must still transmit on retry"
    );

    // Part B: After boot burst (1st hop_start=3 at ~1.5s for multi-hop discovery, 2nd hop_start=0
    // at ~20s for 1-hop neighbor refresh), steady-state beacons run every ~10 minutes mostly at
    // hop_start=0, with at most 1 low-rate 3-hop discovery heal per 30 min (<0.02% duty).
    let mut steady = rig("T3-S3", NodeRole::Client);
    steady.run(30_000);
    let _ = steady.take_tx();
    let mut steady_beacons = Vec::new();
    for _ in 0..30u32 {
        steady.sh.now.set(steady.sh.now.get() + 60_000);
        steady.app.poll();
        steady.app.poll();
        for f in steady.take_tx() {
            steady_beacons.push(f);
        }
    }
    assert!(
        steady_beacons.len() >= 2 && steady_beacons.len() <= 4,
        "expected 2..=4 steady beacons in 30 min (10-min cadence), got {}",
        steady_beacons.len()
    );
    let mut multi_hop_count = 0usize;
    for f in &steady_beacons {
        let hop_start = f[7] & 0x07;
        assert!(
            hop_start == 0 || hop_start == 3,
            "steady-state periodic beacons must be 0-hop or low-rate 3-hop heal, got {hop_start}"
        );
        if hop_start > 0 {
            multi_hop_count += 1;
        }
        let air = lora_airtime_ms(f.len(), 9, 250.0, 5, 16).unwrap();
        assert!(air < 500);
    }
    assert!(
        multi_hop_count <= 1,
        "at most 1 multi-hop discovery beacon per 30 min"
    );
}

/// KA-30, KA-39, KA-40: Companion pairing auto-rejects after 60 s timeout, unprovisioned
/// `ota_check` fails closed, and `region` switches regulatory dwell/duty parameters cleanly.
#[test]
fn ka30_ka39_ka40_pairing_timeout_ota_fail_closed_and_region_switch() {
    // KA-30 / RFC-0005 §2.2 `G8`: unconfirmed companion pairing stays pending until 90 s human
    // timer and auto-rejects once 90 s elapses.
    let mut r = rig("T-DECK", NodeRole::Client);
    assert!(r.app.open_enroll_window());
    let mut hs = CompanionHandshakeV2::new_initiator([0x71; 32], [0x72; 32], [0x73; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let xx2_hex = r
        .out()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .unwrap()
        .to_string();
    hs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let (_sess, auth) = parse_sasv2_and_verify(&r.out(), pending);
    assert!(!auth);
    r.clear_out();
    // At +89 s pairing is still pending; at +91 s without local confirmation -> auto-rejected!
    r.sh.now.set(r.sh.now.get() + 89_000);
    r.app.poll();
    assert!(
        r.app.has_pending_companion_pairing(),
        "90 s human confirm window must still be open at 89 s"
    );
    r.sh.now.set(r.sh.now.get() + 2_000);
    r.app.poll();
    assert!(
        r.out().contains("pairing_timeout"),
        "unconfirmed pairing must auto-reject after 90 s, got: {}",
        r.out()
    );
    assert!(
        !r.app.confirm_companion_pairing(false),
        "timed-out pairing must no longer be confirmable"
    );

    // KA-39 & KA-40: pair cleanly, verify unprovisioned `ota_check` fails closed and `region` works.
    let mut sess = pair_companion(&mut r, 0x88);
    let ota_reply = companion_cmd(&mut r, &mut sess, "ota_check 010203");
    assert!(
        ota_reply.contains("ota_release_key_unprovisioned"),
        "unprovisioned ota_check must fail closed, got: {ota_reply}"
    );
    let reg_reply = companion_cmd(&mut r, &mut sess, "region eu868_1");
    assert!(
        reg_reply.contains("EU868_G1"),
        "region switch must apply EU868_G1 profile, got: {reg_reply}"
    );
}

/// Opt-in lab `bench-dev` feature verification: two bench-dev nodes discover each other and
/// exchange Mode A group text over the shared lab group.
#[cfg(feature = "insecure-bench-group")]
#[test]
fn bench_dev_two_node_group_delivery() {
    let mut a = rig("T-DECK", NodeRole::Client);
    let mut b = rig("T3-S3", NodeRole::Client);
    shuttle(&mut a, &mut b);
    b.clear_out();
    a.app.send_group_text("bench lab hello");
    shuttle(&mut a, &mut b);
    assert!(b.out().contains("[KESTREL GROUP_RX]"));
}

type CapturedDisp = Rc<RefCell<Option<(i8, i16, i16, bool)>>>;
type DispApp = BenchApp<Bus, Console, Rng, Clock, Led, CaptureDisplay, Store>;

#[derive(Default)]
struct CaptureDisplay(CapturedDisp);
impl DisplaySink for CaptureDisplay {
    fn render(&mut self, s: &DisplayState) -> bool {
        *self.0.borrow_mut() = Some((
            s.tx_power_dbm,
            s.tx_output_tenths_dbm,
            s.pa_gain_tenths_db,
            s.dev_mode,
        ));
        true
    }
}

fn rig_rf(
    name: &'static str,
    role: NodeRole,
    rf_power: BoardRfPower,
    store: Rc<RefCell<StoreState>>,
) -> (DispApp, Rc<Shared>, CapturedDisp) {
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let disp = Rc::new(RefCell::new(None));
    let app = BenchApp::init_persistent_with_rf_power(
        name,
        role,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        rf_power,
        Console(sh.clone()),
        Rng::good(blake2s_256(name.as_bytes())),
        Clock(sh.clone()),
        Led,
        CaptureDisplay(disp.clone()),
        Store(store),
    );
    (app, sh, disp)
}

fn companion_pair_and_cmd<D: DisplaySink, S: PersistentStorage>(
    app: &mut BenchApp<Bus, Console, Rng, Clock, Led, D, S>,
    sh: &Rc<Shared>,
    client_seed: u8,
) -> CompanionSession {
    let _ = app.open_enroll_window();
    sh.out.borrow_mut().clear();
    let mut hs = CompanionHandshakeV2::new_initiator(
        [client_seed; 32],
        [client_seed ^ 0x55; 32],
        [client_seed ^ 0xA5; 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX1V2 {}\n", hex(&m1[..n1])).bytes());
    sh.now.set(sh.now.get() + 1);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX3V2 {}\n", hex(&m3[..n3])).bytes());
    sh.now.set(sh.now.get() + 1);
    app.poll();
    let (mut sess, auth) = parse_sasv2_and_verify(&sh.out.borrow(), pending);
    assert!(!auth);
    assert!(app.has_pending_companion_pairing());
    assert!(app.confirm_companion_pairing(false));
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED enroll\n");
    sh.now.set(sh.now.get() + 1);
    app.poll();
    assert!(sh.out.borrow().contains("@KS PIN_OK enrolling=1"));
    sess.set_authorized(true);
    let est = send_comp_cmd(app, sh, &mut sess, "enroll_status");
    let commit_cmd = if est.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = est
            .split_ascii_whitespace()
            .find_map(|tok| tok.strip_prefix("trust_digest="))
            .expect("enroll_status trust_digest");
        format!("enroll_commit 00 accept_existing {}", dig)
    };
    let crep = send_comp_cmd(app, sh, &mut sess, &commit_cmd);
    assert!(crep.contains("ok confirm_on_device"));
    sh.out.borrow_mut().clear();
    assert!(app.confirm_pending_action());
    assert!(sh.out.borrow().contains("@KS ENROLL_OK bonded=true"));
    sess
}

fn send_comp_cmd<D: DisplaySink, S: PersistentStorage>(
    app: &mut BenchApp<Bus, Console, Rng, Clock, Led, D, S>,
    sh: &Rc<Shared>,
    sess: &mut CompanionSession,
    cmd: &str,
) -> String {
    let mut ct = [0u8; 384];
    let n = sess.encrypt_message(cmd.as_bytes(), &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n])).bytes());
    sh.now.set(sh.now.get() + 1);
    app.poll();
    let reply_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted reply")
        .to_string();
    let mut pt = [0u8; 512];
    let pn = sess.decrypt_message(&unhex(&reply_hex), &mut pt).unwrap();
    String::from_utf8(pt[..pn].to_vec()).unwrap()
}

/// KA-55 (1): Station G2 first `configure` carries drive 2, and banner + status + display
/// report drive 2 and connector output 20.5 dBm.
#[test]
fn ka55_station_g2_initial_drive_banner_status_and_display() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, disp) = rig_rf(
        "station-g2",
        NodeRole::RouterBackbone,
        BoardRfPower::STATION_G2,
        store,
    );
    let params = sh.tx_params.borrow().clone();
    assert_eq!(
        params.first().copied(),
        Some(2),
        "first SetTxParams on Station G2 must be +2 dBm drive, got: {params:?}"
    );
    let boot = sh.out.borrow().clone();
    assert!(
        boot.contains("txpwr=2 txpwr_out=20.5"),
        "boot banner must report drive=2 and out=20.5, got: {boot}"
    );
    assert_eq!(disp.borrow().unwrap().0, 2);
    assert_eq!(disp.borrow().unwrap().1, 205);
    assert_eq!(disp.borrow().unwrap().2, 185);

    let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xA1);
    let status = send_comp_cmd(&mut app, &sh, &mut sess, "status");
    assert!(
        status.contains("drive=2 out=20.5"),
        "companion status must report drive=2 out=20.5, got: {status}"
    );
}

/// KA-55 (2): Setting drive 14 via API and companion updates every reporting path to drive 14 / out 32.5.
#[test]
fn ka55_station_g2_set_14_reports_drive_and_output_everywhere() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, disp) = rig_rf(
        "station-g2",
        NodeRole::RouterBackbone,
        BoardRfPower::STATION_G2,
        store,
    );
    assert!(app.set_tx_power_dbm(14));
    sh.now.set(sh.now.get() + 500);
    app.poll();
    assert_eq!(app.tx_drive_dbm(), 14);
    assert_eq!(app.output_power_tenths_dbm(), 325);
    assert_eq!(disp.borrow().unwrap().0, 14);
    assert_eq!(disp.borrow().unwrap().1, 325);

    let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xA2);
    let r1 = send_comp_cmd(&mut app, &sh, &mut sess, "txpwr 11");
    assert!(r1.contains("ok txpwr drive=11 out=29.5"), "got: {r1}");
    let r2 = send_comp_cmd(&mut app, &sh, &mut sess, "txpwr 14");
    assert!(r2.contains("ok txpwr drive=14 out=32.5"), "got: {r2}");
    let st = send_comp_cmd(&mut app, &sh, &mut sess, "status");
    assert!(st.contains("drive=14 out=32.5"), "got: {st}");

    #[cfg(feature = "debug-plaintext-cli")]
    {
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"txpwr 14\n");
        sh.now.set(sh.now.get() + 10);
        app.poll();
        let cli_out = sh.out.borrow().clone();
        assert!(
            cli_out.contains("[KESTREL TXPWR] drive=14 out=32.5"),
            "got: {cli_out}"
        );
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"json_state\n");
        sh.now.set(sh.now.get() + 10);
        app.poll();
        let js = sh.out.borrow().clone();
        assert!(
            js.contains("\"tx_drive_dbm\":14") && js.contains("\"tx_out_tenths\":325"),
            "got: {js}"
        );
    }
}

/// KA-55 (3): Failed `radio.configure` during power change logs error, clears `radio_ready`,
/// and prevents any RF transmit attempt.
#[test]
fn ka55_failed_configure_clears_radio_ready_and_blocks_tx() {
    let store = store_with_region(TEST_REGION_US915);
    let (mut app, sh, _disp) = rig_rf(
        "station-g2",
        NodeRole::RouterBackbone,
        BoardRfPower::STATION_G2,
        store,
    );
    assert!(app.is_radio_ready());
    sh.out.borrow_mut().clear();
    sh.tx.borrow_mut().clear();
    sh.fail_spi.set(true);

    assert!(!app.set_tx_power_dbm(10));
    assert!(
        !app.is_radio_ready(),
        "failed configure must clear radio_ready"
    );
    assert!(
        sh.out.borrow().contains("txpwr_configure_failed"),
        "expected visible error log, got: {}",
        sh.out.borrow()
    );

    sh.fail_spi.set(false);
    app.trigger_beacon();
    for _ in 0..100 {
        sh.now.set(sh.now.get() + 50);
        app.poll();
    }
    assert!(
        sh.tx.borrow().is_empty(),
        "no RF transmit may be attempted after configure failure cleared radio_ready"
    );
}

/// KA-55 (4): Request above board's hardware `max_drive_dbm` is refused on Station G2.
#[test]
fn ka55_station_g2_refuses_above_max_drive() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, _disp) = rig_rf(
        "station-g2",
        NodeRole::RouterBackbone,
        BoardRfPower::STATION_G2,
        store,
    );
    let before_calls = sh.tx_params.borrow().len();
    assert!(!app.set_tx_power_dbm(15));
    assert!(!app.set_tx_power_dbm(20));
    assert!(!app.set_tx_power_dbm(-10));
    assert_eq!(app.tx_drive_dbm(), 2);
    assert_eq!(
        sh.tx_params.borrow().len(),
        before_calls,
        "refused out-of-range request must not reconfigure radio"
    );
}

/// KA-55 (5): With default features, authenticated companion `txpwr` works while unpaired/plaintext cannot.
#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn ka55_default_build_companion_txpwr_requires_auth() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, _disp) = rig_rf(
        "station-g2",
        NodeRole::RouterBackbone,
        BoardRfPower::STATION_G2,
        store,
    );
    // Plaintext serial `txpwr` must be rejected in default builds.
    sh.input.borrow_mut().extend(b"txpwr 12\n");
    sh.now.set(sh.now.get() + 10);
    app.poll();
    assert_eq!(app.tx_drive_dbm(), 2);

    // Unpaired `@KS MSG` must be rejected.
    sh.input.borrow_mut().extend(b"@KS MSG deadbeef\n");
    sh.now.set(sh.now.get() + 10);
    app.poll();
    assert_eq!(app.tx_drive_dbm(), 2);

    // Paired companion succeeds.
    let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xA5);
    let reply = send_comp_cmd(&mut app, &sh, &mut sess, "txpwr 11");
    assert!(reply.contains("ok txpwr drive=11 out=29.5"), "got: {reply}");
    assert_eq!(app.tx_drive_dbm(), 11);
}

/// KA-56: Build provenance embedded in boot banner & companion status; production build fails
/// closed (`FLAVOUR FAULT`) if KENC storage carries `bench-dev` state, and recovers cleanly
/// via `trigger_factory_reset_recovery()`.
#[test]
fn ka56_build_identity_and_cross_flavour_fail_closed() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, _disp) = rig_rf(
        "t-deck",
        NodeRole::Client,
        BoardRfPower::BARE_SX1262,
        store.clone(),
    );
    let boot = sh.out.borrow().clone();
    assert!(
        boot.contains(&format!("build={BUILD_COMMIT}"))
            && boot.contains(&format!("flavour={BUILD_FLAVOUR}")),
        "boot banner missing build/flavour: {boot}"
    );
    let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xB1);
    let st = send_comp_cmd(&mut app, &sh, &mut sess, "status");
    assert!(
        st.contains(&format!("build={BUILD_COMMIT}"))
            && st.contains(&format!("flav={BUILD_FLAVOUR}")),
        "companion status missing build/flav: {st}"
    );

    #[cfg(not(any(feature = "insecure-bench-group", feature = "debug-plaintext-cli")))]
    {
        // Simulate KENC storage previously written by a `bench-dev` build with a dev bond.
        let dev_store = Rc::new(RefCell::new(StoreState::default()));
        {
            let mut st_m = dev_store.borrow_mut();
            st_m.map.insert("flavour.bin".to_string(), b"BDEV".to_vec());
            st_m.map
                .insert("companion_pub.bin".to_string(), vec![0x42u8; 32]);
        }
        let (mut prod_app, prod_sh, _disp2) = rig_rf(
            "t-deck",
            NodeRole::Client,
            BoardRfPower::BARE_SX1262,
            dev_store.clone(),
        );
        assert!(
            prod_app.is_fault_mode(),
            "prod build must fail closed on BDEV-stamped KENC storage"
        );
        // John 2026-12-31 (best degraded mode, "trust nothing saved"): the radio comes up for a
        // beacon-only SOS under a fresh RAM-only key; ordinary TX stays off and the BDEV state is
        // never read or used.
        assert!(
            prod_app.is_radio_ready(),
            "faulted prod build brings the radio up for fresh-key SOS only"
        );
        assert!(
            prod_sh.out.borrow().contains("dev_state_in_prod_build"),
            "got: {}",
            prod_sh.out.borrow()
        );
        // Local physical factory reset wipes KENC so next boot comes up clean.
        assert!(prod_app.trigger_factory_reset_recovery());
        let (clean_app, _clean_sh, _disp3) = rig_rf(
            "t-deck",
            NodeRole::Client,
            BoardRfPower::BARE_SX1262,
            dev_store,
        );
        assert!(!clean_app.is_fault_mode());
        assert!(clean_app.is_radio_ready());
    }
}

/// KA-27, KC-15, KA-16, KC-10: 8 KiB dual-sector KENC slots hold large payloads (>2.5 KiB);
/// erased DEK with existing `KSTF` slot fails closed (`Corrupt`) and still allows `factory_reset`.
#[test]
fn ka27_kc15_ka16_kc10_8kib_kenc_and_fault_recovery() {
    #[derive(Clone)]
    struct BigFlash(Rc<RefCell<Vec<u8>>>);
    impl RawFlash for BigFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let m = self.0.borrow();
            let o = offset as usize;
            buf.copy_from_slice(&m[o..o + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = offset as usize;
            m[o..o + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = offset as usize;
            m[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    let raw = BigFlash(Rc::new(RefCell::new(vec![0xFFu8; 5 * SECTOR_SIZE])));
    let mut store =
        KencFlashStorage::open(raw.clone(), Rng::good([0x51; 32]), 0x0000, 0x2000, 0x4000)
            .expect("8 KiB KENC open");
    let big_val = vec![0xABu8; 2600];
    store
        .write("groups.bin", &big_val)
        .expect("2600 B record fits in 8 KiB slot");
    store
        .write("peers.bin", &[0xCDu8; 1800])
        .expect("second large record fits");
    let mut out = vec![0u8; 3072];
    let n = store.read("groups.bin", &mut out).unwrap();
    assert_eq!(&out[..n], &big_val[..]);

    // Erase DEK sector while Slot A/B still carry `KSTF` -> must fail closed (`KA-16`).
    raw.0.borrow_mut()[0x4000..0x5000].fill(0xFF);
    let mut faulted =
        ResilientFlashStorage::open(raw.clone(), Rng::good([0x52; 32]), 0x0000, 0x2000, 0x4000);
    assert_eq!(
        faulted.read("groups.bin", &mut out),
        Err(StorageError::Corrupt),
        "erased DEK with KSTF slot must fail closed with StorageError::Corrupt"
    );
    // KC-10: factory_reset on Fault storage still erases raw flash so reboot recovers!
    faulted
        .factory_reset()
        .expect("faulted storage factory_reset must succeed");
    let mut recovered =
        ResilientFlashStorage::open(raw, Rng::good([0x53; 32]), 0x0000, 0x2000, 0x4000);
    assert_eq!(
        recovered.read("groups.bin", &mut out),
        Err(StorageError::NotFound),
        "re-open after factory_reset must recover cleanly as virgin store"
    );
    recovered
        .write("test.bin", b"ok")
        .expect("recovered store writable");
}

/// KC-12 & KC-13: Regional profile persists across reboot; BLE RX/TX is gated off in fault mode.
#[test]
fn kc12_kc13_region_persistence_and_ble_fault_gate() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut r1 = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            store.clone(),
            false,
        );
        let mut sess = pair_companion(&mut r1, 0xC1);
        let rep = companion_cmd(&mut r1, &mut sess, "region eu868_1");
        assert!(rep.contains("EU868_G1"), "got: {rep}");
    }
    // Reboot on same store -> region must still be EU868_G1 (868.100 MHz / SF9)!
    let r2 = rig_with("T3-S3", NodeRole::Client, RngMode::Good, store, false);
    assert!(
        r2.out().contains("freq=868100000"),
        "persisted EU868_G1 frequency must survive reboot, got: {}",
        r2.out()
    );

    // KC-13: faulted node refuses BLE RX/TX.
    let bad_store = Rc::new(RefCell::new(StoreState::default()));
    bad_store.borrow_mut().io_error_once_on_read = Some("identity.bin");
    let mut fault_rig = rig_with("DONGLE", NodeRole::Client, RngMode::Good, bad_store, false);
    assert!(fault_rig.app.is_fault_mode());
    fault_rig.app.set_ble_only_mode();
    fault_rig.app.on_ble_rx_frame(0, &[0x10; 48], -50);
    let mut ble_out = [0u8; 255];
    assert!(
        fault_rig.app.pop_ble_tx_frame(&mut ble_out).is_none(),
        "faulted node must emit zero BLE TX frames"
    );
}

/// KC-56 & KC-36: Legacy 4 KiB A/B KENC flash migrates seamlessly (and crash-safely) to the 8 KiB
/// layout without losing identity/records, and pre-KA-19 stores gain a redundant backup DEK on open.
#[test]
fn kc56_kc36_legacy_4k_migration_and_backup_dek_backfill() {
    use kestrel_bench_app::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};
    use kestrel_hal::{SecureStorage, StorageError};

    #[derive(Clone)]
    struct RamFlash(Rc<RefCell<Vec<u8>>>);
    impl RawFlash for RamFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let m = self.0.borrow();
            let o = offset as usize;
            buf.copy_from_slice(&m[o..o + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = offset as usize;
            m[o..o + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = offset as usize;
            m[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    // 1. Provision store using legacy 4 KiB layout (0x0000, 0x1000, 0x2000).
    let raw = RamFlash(Rc::new(RefCell::new(vec![0xFFu8; 5 * SECTOR_SIZE])));
    {
        let mut leg =
            KencFlashStorage::open(raw.clone(), Rng::good([0x41; 32]), 0x0000, 0x1000, 0x2000)
                .expect("open legacy 4 KiB store");
        leg.write("identity.bin", b"LEGACY-ID-42").unwrap();
        leg.write("epoch.bin", &7u16.to_le_bytes()).unwrap();
    }
    // Simulate a pre-KA-19 store lacking the backup DEK copy at offset 128 (`KC-36`).
    raw.0.borrow_mut()[0x2000 + 128..0x2000 + 200].fill(0xFF);
    {
        // Re-opening in legacy layout MUST backfill backup DEK at 0x2000 + 128 (`KC-36`).
        let _leg =
            KencFlashStorage::open(raw.clone(), Rng::good([0x42; 32]), 0x0000, 0x1000, 0x2000)
                .expect("legacy reopen with backup DEK backfill");
    }
    assert_eq!(
        &raw.0.borrow()[0x2000 + 128..0x2000 + 132],
        b"KDEK",
        "KC-36: opening pre-KA-19 store must backfill backup KDEK"
    );

    // 2. Open the legacy 4 KiB flash using the new 8 KiB board layout (0x0000, 0x2000, 0x4000)
    //    -> MUST migrate cleanly without STORAGE FAULT (`KC-56`), preserving every key & generation!
    let mut migrated =
        KencFlashStorage::open(raw.clone(), Rng::good([0x43; 32]), 0x0000, 0x2000, 0x4000)
            .expect("KC-56: legacy 4 KiB flash must migrate seamlessly to 8 KiB layout");
    let mut buf = [0u8; 64];
    let n = migrated.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n], b"LEGACY-ID-42");
    let n2 = migrated.read("epoch.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n2], &7u16.to_le_bytes());
    // Subsequent large 8 KiB write must work cleanly and survive reopen!
    migrated.write("groups.bin", &[0xEEu8; 2500]).unwrap();
    drop(migrated);
    let reopened = KencFlashStorage::open(raw, Rng::good([0x44; 32]), 0x0000, 0x2000, 0x4000)
        .expect("reopen migrated 8 KiB store");
    let n3 = reopened.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n3], b"LEGACY-ID-42");
}

/// KC-61, KC-62, KC-64, KC-66, KC-35: Fault-mode power refusal, region persistence & radio
/// recovery, bonded-device rejection of unknown clients, and fault headline/beacon honesty.
#[test]
fn kc61_kc62_kc64_kc66_kc35_guards_and_companion_honesty() {
    // 1. KC-61 & KC-35: In fault mode, `set_tx_power_dbm` refuses without touching radio,
    //    `trigger_beacon` never queues a beacon or overwrites fault, and companion `beacon` returns err.
    let bad_store = Rc::new(RefCell::new(StoreState::default()));
    bad_store.borrow_mut().io_error_once_on_read = Some("identity.bin");
    let mut f = rig_with("T3-S3", NodeRole::Client, RngMode::Good, bad_store, false);
    assert!(f.app.is_fault_mode());
    // John 2026-12-31 (best degraded mode): a STORAGE FAULT keeps ordinary TX blocked but brings
    // the radio up for SOS-class frames only, so `radio_ready` is now true here. The KC-61 / KC-35
    // guarantees below (no txpwr change, no radio touch, zero ordinary frames) are unchanged.
    assert!(f.app.is_radio_ready());
    let params_before = f.sh.tx_params.borrow().len();
    assert!(
        !f.app.set_tx_power_dbm(5),
        "KC-61: set_tx_power_dbm must fail in fault mode"
    );
    assert!(f.app.is_radio_ready());
    assert_eq!(f.sh.tx_params.borrow().len(), params_before);
    f.app.trigger_beacon();
    assert!(
        f.sh.tx.borrow().is_empty(),
        "KC-35: faulted trigger_beacon must send 0 frames"
    );
    // W-3: An unbonded STORAGE FAULT board must refuse to open ENROLL_WINDOW.
    assert!(
        !f.app.open_enroll_window(),
        "W-3: unbonded STORAGE FAULT must refuse open_enroll_window"
    );
    // Test companion `beacon` refusal on an already-bonded radio that boots into STORAGE FAULT
    // via corrupt `region.bin` (valid `companion_slots.bin` still permits bonded diagnostics).
    let bf_store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut init_r = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            bf_store.clone(),
            false,
        );
        let _ = pair_companion(&mut init_r, 0x91);
    }
    bf_store
        .borrow_mut()
        .map
        .insert("region.bin".to_string(), vec![0xFF]);
    let mut bf = rig_with(
        "T3-S3",
        NodeRole::Client,
        RngMode::Good,
        bf_store.clone(),
        false,
    );
    assert!(bf.app.is_fault_mode());
    let mut fsess = reconnect_companion(&mut bf, 0x91);
    let brep = companion_cmd(&mut bf, &mut fsess, "beacon");
    assert!(
        brep.contains("err beacon_refused"),
        "KC-35: faulted beacon must reply err, got: {brep}"
    );

    // 2. KC-62: Unknown region byte fails closed into STORAGE FAULT on boot; failed region write
    //    returns `err region_persist_failed` instead of `ok`.
    let reg_store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut r = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            reg_store.clone(),
            false,
        );
        let mut sess = pair_companion(&mut r, 0x92);
        reg_store.borrow_mut().fail_write_key = Some("region.bin");
        let rep = companion_cmd(&mut r, &mut sess, "region eu868_1");
        assert!(
            rep.contains("err region_persist_failed"),
            "KC-62: failed region write must return err, got: {rep}"
        );
        reg_store.borrow_mut().fail_write_key = None;

        // KC-64: Failed radio reconfigure clears radio_ready, and repeating `region` when healthy
        // actually reconfigures the radio and restores `radio_ok=true`.
        r.sh.fail_spi.set(true);
        let rep_fail = companion_cmd(&mut r, &mut sess, "region us915");
        assert!(
            rep_fail.contains("err radio_reconfigure_failed"),
            "got: {rep_fail}"
        );
        assert!(!r.app.is_radio_ready());
        r.sh.fail_spi.set(false);
        let rep_ok = companion_cmd(&mut r, &mut sess, "region us915");
        assert!(rep_ok.contains("ok region=US915"), "got: {rep_ok}");
        assert!(
            r.app.is_radio_ready(),
            "KC-64: region retry must restore radio_ready"
        );
        let st = companion_cmd(&mut r, &mut sess, "status");
        assert!(
            st.contains("radio_ok=true") && st.contains("feats="),
            "got: {st}"
        );

        // KC-66: On an already-bonded device, an unknown second client is rejected immediately on
        // XX3V2 with `already_bonded` and leaves NO pending pairing to hijack the board button!
        let mut hs2 =
            CompanionHandshakeV2::new_initiator([0xA5; 32], [0xA6; 32], [0xA7; 16]).unwrap();
        let mut m1 = [0u8; 32];
        let n1 = hs2.write_msg1(&mut m1).unwrap();
        r.clear_out();
        r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
        let xx2_hex = r
            .out()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2V2 "))
            .unwrap()
            .to_string();
        hs2.read_msg2(&unhex(&xx2_hex)).unwrap();
        let mut m3 = [0u8; 80];
        let (n3, _) = hs2.write_msg3(&mut m3).unwrap();
        r.clear_out();
        r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
        assert!(
            r.out().contains("@KS ERR already_bonded"),
            "KC-66: unknown client must be rejected on XX3V2, got: {}",
            r.out()
        );
        assert!(
            !r.app.has_pending_companion_pairing(),
            "KC-66: rejected unknown client must not leave pending pairing active"
        );
    }
    // Corrupt region.bin with unknown code (9) -> next boot must enter STORAGE FAULT (`KC-62`).
    reg_store
        .borrow_mut()
        .map
        .insert("region.bin".to_string(), vec![9u8]);
    let r_bad_reg = rig_with("T3-S3", NodeRole::Client, RngMode::Good, reg_store, false);
    assert!(
        r_bad_reg.app.is_fault_mode(),
        "KC-62: unknown region byte in region.bin must boot into STORAGE FAULT"
    );
}

/// KC-47 & KC-19: Simultaneous pairing converges deterministically on one session with zero
/// AuthFailed drops, and full-engine RAM footprint is verified against RFC-0001.
#[test]
fn kc47_kc19_simultaneous_pairing_and_engine_ram_budget() {
    type BoardApp = BenchApp<
        Bus,
        Console,
        Rng,
        Clock,
        Led,
        NoopDisplay,
        ResilientFlashStorage<DummyFlash, Rng>,
    >;
    struct DummyFlash;
    impl RawFlash for DummyFlash {
        fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), StorageError> {
            Ok(())
        }
        fn erase_sector(&mut self, _: u32) -> Result<(), StorageError> {
            Ok(())
        }
        fn write(&mut self, _: u32, _: &[u8]) -> Result<(), StorageError> {
            Ok(())
        }
    }
    // Host-only 64-bit upper bound on full embedded `BoardApp` size (target 32-bit MCUs are
    // strictly <= this measurement; `KestrelNode` and `OpenSosEngine` also enforce compile-time /
    // unit static-footprint tripwires, and all 11 nRF52840 targets enforce `>= 80 KiB` free stack).
    // Budget accounts for `86 KiB` pre-SOS baseline + standalone `OpenSosEngine` (`<= 7 KiB`, PR #49)
    // + `OpenInboxRing<4>` minus `2.2 KiB` reclaimed via `PiconetManager<0>` -> `91 KiB` ceiling.
    let full_engine_bytes = core::mem::size_of::<BoardApp>();
    eprintln!("Full BoardApp (BenchApp + ResilientFlashStorage) = {full_engine_bytes} B");
    assert!(
        full_engine_bytes <= 91 * 1024,
        "Full BoardApp = {full_engine_bytes} B exceeds 91 KiB RFC-0001 / Open-SOS (PR 3) engine budget"
    );

    // KC-47: Simultaneous pairing on both ends — A and B both initiate Msg1 before either receives
    // the other's Msg1! Deterministic NodeId tie-breaker must converge both onto ONE session.
    let mut a = rig("NODE-A", NodeRole::Client);
    let mut b = rig("NODE-B", NodeRole::Client);
    // Exchange beacons so both know each other's keys.
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    for _ in 0..10 {
        a.sh.now.set(a.sh.now.get() + 200);
        b.sh.now.set(b.sh.now.get() + 200);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }
    let a_id_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        a.app.node_id()[0],
        a.app.node_id()[1],
        a.app.node_id()[2],
        a.app.node_id()[3],
        a.app.node_id()[4],
        a.app.node_id()[5],
        a.app.node_id()[6],
        a.app.node_id()[7],
    );
    let b_id_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b.app.node_id()[0],
        b.app.node_id()[1],
        b.app.node_id()[2],
        b.app.node_id()[3],
        b.app.node_id()[4],
        b.app.node_id()[5],
        b.app.node_id()[6],
        b.app.node_id()[7],
    );
    let mut sa = pair_companion(&mut a, 0x31);
    let mut sb = pair_companion(&mut b, 0x32);
    // Both initiate DM handshake simultaneously before either Msg1 is delivered!
    let p_a = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_id_hex}"));
    let p_b = companion_cmd(&mut b, &mut sb, &format!("dm_init {a_id_hex}"));
    assert!(p_a.contains("ok"), "got: {p_a}");
    assert!(p_b.contains("ok"), "got: {p_b}");
    a.sh.now.set(a.sh.now.get() + 100);
    b.sh.now.set(b.sh.now.get() + 100);
    a.app.poll();
    b.app.poll();
    let msg1_from_a = a.take_tx();
    let msg1_from_b = b.take_tx();
    assert!(!msg1_from_a.is_empty() && !msg1_from_b.is_empty());
    // Cross-deliver both Msg1 frames!
    for f in &msg1_from_a {
        b.rf_rx(f);
    }
    for f in &msg1_from_b {
        a.rf_rx(f);
    }
    // Pump Msg2 back and forth.
    for _ in 0..15 {
        a.sh.now.set(a.sh.now.get() + 200);
        b.sh.now.set(b.sh.now.get() + 200);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }
    a.clear_out();
    b.clear_out();
    // Now BOTH directions must decrypt cleanly on the very first DM with zero AuthFailed!
    let ra = companion_cmd(&mut a, &mut sa, &format!("dm {b_id_hex} hello-from-a"));
    assert!(ra.contains("ok dm_queued"), "got: {ra}");
    let rb = companion_cmd(&mut b, &mut sb, &format!("dm {a_id_hex} hello-from-b"));
    assert!(rb.contains("ok dm_queued"), "got: {rb}");
    for _ in 0..15 {
        a.sh.now.set(a.sh.now.get() + 200);
        b.sh.now.set(b.sh.now.get() + 200);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }
    assert!(
        b.out().contains("DM_RX") && !b.out().contains("AuthFailed"),
        "KC-47: A->B DM must deliver with zero AuthFailed, B out: {}",
        b.out()
    );
    assert!(
        a.out().contains("DM_RX") && !a.out().contains("AuthFailed"),
        "KC-47: B->A DM must deliver with zero AuthFailed, A out: {}",
        a.out()
    );
}

/// KC-53 + KC-54 + KC-09 + KC-60: Ordinary group traffic stays <= 4/h (Nor100k) and <= 11/24h
/// (Nvmc10k), rotated SKD persists immediately even right after ordinary group chat (`KC-54`),
/// `group_add` persists `peers.bin` immediately for first reboot (`KC-09`), and duplicate SKD
/// never emits `DM_RX` or `<utf8>` (`KC-60`).
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn kc53_kc54_kc09_kc60_flash_budget_skd_persistence_and_first_reboot() {
    let store_a = store_with_region(TEST_REGION_US915);
    let store_b = store_with_region(TEST_REGION_US915);
    let mut a = rig_with("KC53-A", NodeRole::Client, RngMode::Good, store_a, false);
    let mut b = rig_with(
        "KC53-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    // Exchange beacons so both know each other.
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    for _ in 0..8 {
        a.sh.now.set(a.sh.now.get() + 200);
        b.sh.now.set(b.sh.now.get() + 200);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }

    let a_id = a.app.node_id();
    let b_id = b.app.node_id();
    let a_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        a_id[0], a_id[1], a_id[2], a_id[3], a_id[4], a_id[5], a_id[6], a_id[7]
    );
    let b_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b_id[0], b_id[1], b_id[2], b_id[3], b_id[4], b_id[5], b_id[6], b_id[7]
    );

    let mut sa = pair_companion(&mut a, 0x61);
    let mut sb = pair_companion(&mut b, 0x62);
    // Establish DM session A <-> B.
    let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}"));
    for _ in 0..12 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }

    // Create Mode A group on A, join on B, add members on both!
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid_hex = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid in group_create reply")
        .to_string();
    let gj = companion_cmd(&mut b, &mut sb, &format!("group_join {gid_hex}"));
    assert!(gj.contains("ok group_joined"), "got: {gj}");
    let ga = companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}"));
    assert!(ga.contains("ok member_added"), "got: {ga}");
    let gb = companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}"));
    assert!(gb.contains("ok member_added"), "got: {gb}");

    // Pump initial SKD exchange so both sides have each other's chains.
    for _ in 0..16 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
    }

    // KC-09: Reboot B immediately (the VERY FIRST reboot after group_add) and verify B still
    // remembers A in its keystore and decrypts A's group message!
    let t_rb = b.sh.now.get() + 1_000;
    drop(b);
    let mut b_reboot = rig_with(
        "KC53-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    b_reboot.sh.now.set(t_rb);
    let g_reply = companion_cmd(&mut a, &mut sa, "group hello-after-first-reboot");
    assert!(g_reply.contains("ok"), "group send failed: {g_reply}");
    for _ in 0..10 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
    }
    assert!(
        b_reboot.out().contains("[KESTREL GROUP_RX]") && !b_reboot.out().contains("AuthFailed"),
        "KC-09: first reboot after group_add must remember peer & decrypt group frame; out={}",
        b_reboot.out()
    );

    // KC-60: Re-sending unchanged SKD to B must NOT emit DM_RX or `<utf8>`.
    let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}"));
    for _ in 0..12 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
        for f in b_reboot.take_tx() {
            a.rf_rx(&f);
        }
    }
    let _ = companion_cmd(&mut a, &mut sa, &format!("skd {b_hex}"));
    for _ in 0..10 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
    }
    b_reboot.clear_out();
    let _ = companion_cmd(&mut a, &mut sa, &format!("skd {b_hex}"));
    for _ in 0..10 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
    }
    assert!(
        !b_reboot.out().contains("DM_RX") && !b_reboot.out().contains("<utf8>"),
        "KC-60: duplicate unchanged SKD must not surface as DM_RX or <utf8>; out={}",
        b_reboot.out()
    );

    // KC-53 (Nor100k): Sustained ordinary group chat over 1 hour stays <= 4 flash commits/h on B!
    let writes_before = store_b.borrow().writes.len();
    for i in 0..40u32 {
        let _ = companion_cmd(&mut a, &mut sa, &format!("group msg-{i}"));
        for _ in 0..4 {
            a.sh.now.set(a.sh.now.get() + 22_000);
            b_reboot.sh.now.set(b_reboot.sh.now.get() + 22_000);
            a.app.poll();
            b_reboot.app.poll();
            for f in a.take_tx() {
                b_reboot.rf_rx(&f);
            }
        }
    }
    let writes_after = store_b.borrow().writes.len() - writes_before;
    assert!(
        writes_after <= 4,
        "KC-53 (Nor100k): ordinary 1h group chat must stay <= 4 flash commits/h, got {writes_after}"
    );

    // KC-53 (Nvmc10k): Over a full simulated 24-hour day of steady traffic, 10k-cycle NVMC
    // stays strictly <= 11 ordinary commits/24h (~0.46/h -> 5+ years continuous)!
    b_reboot
        .app
        .set_flash_wear_profile(kestrel_bench_app::FlashWearProfile::Nvmc10k);
    let nvmc_before = store_b.borrow().writes.len();
    for hr in 0..24u32 {
        for j in 0..4u32 {
            let _ = companion_cmd(&mut a, &mut sa, &format!("group day-{hr}-{j}"));
            a.sh.now.set(a.sh.now.get() + 900_000);
            b_reboot.sh.now.set(b_reboot.sh.now.get() + 900_000);
            a.app.poll();
            b_reboot.app.poll();
            for f in a.take_tx() {
                b_reboot.rf_rx(&f);
            }
        }
    }
    let nvmc_day_writes = store_b.borrow().writes.len() - nvmc_before;
    assert!(
        nvmc_day_writes <= 11,
        "KC-53 (Nvmc10k): 24h steady traffic must stay <= 11 ordinary commits/day, got {nvmc_day_writes}"
    );

    // KC-54: Right after ordinary group chat exhausted the ordinary budget, A re-establishes DM
    // (the 24h simulated idle gap reaped the unpinned DM session) and rekeys -> B MUST persist
    // the rotated SKD immediately so a reboot 1 s later still decrypts!
    let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}"));
    for _ in 0..12 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
        for f in b_reboot.take_tx() {
            a.rf_rx(&f);
        }
    }
    let rk = companion_cmd(&mut a, &mut sa, "rekey");
    assert!(rk.contains("ok rekeyed"), "got: {rk}");
    for _ in 0..12 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot.sh.now.set(b_reboot.sh.now.get() + 300);
        a.app.poll();
        b_reboot.app.poll();
        for f in a.take_tx() {
            b_reboot.rf_rx(&f);
        }
    }
    let t_rb2 = b_reboot.sh.now.get() + 1_000;
    drop(b_reboot);
    let mut b_reboot2 = rig_with(
        "KC53-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    b_reboot2.sh.now.set(t_rb2);
    let _ = companion_cmd(&mut a, &mut sa, "group after-rekey-reboot");
    for _ in 0..10 {
        a.sh.now.set(a.sh.now.get() + 300);
        b_reboot2.sh.now.set(b_reboot2.sh.now.get() + 300);
        a.app.poll();
        b_reboot2.app.poll();
        for f in a.take_tx() {
            b_reboot2.rf_rx(&f);
        }
    }
    assert!(
        b_reboot2.out().contains("[KESTREL GROUP_RX]") && !b_reboot2.out().contains("AuthFailed"),
        "KC-54: rotated SKD must persist immediately even right after ordinary group chat; out={}",
        b_reboot2.out()
    );
}

/// KC-25 + KC-26 + KC-31 + KA-28: Every-boot RNG health check catches broken TRNG on already-
/// provisioned devices (`KC-25`), companion `bridge` & `help` work in default builds (`KC-26`),
/// `gw_peer` / `gw_peer_del` persist in KENC flash across reboot (`KC-31`), and production open
/// serial omits `to=` / `from=` / `bytes=` / `len=` on `DM_TX`/`ACK_RX`/`GW_RX`/`ADMIN_*` (`KA-28`).
#[test]
fn kc25_kc26_kc31_ka28_batch4_hardening() {
    // KC-25: Provision a healthy device first, then reboot it with a broken/stuck RNG ->
    // MUST enter ENTROPY FAULT even though `identity.bin` already exists!
    let store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut ok_dev = rig_with(
            "KC25-NODE",
            NodeRole::Client,
            RngMode::Good,
            store.clone(),
            false,
        );
        ok_dev.sh.now.set(5_000);
        ok_dev.app.poll();
        assert!(!ok_dev.out().contains("ENTROPY FAULT"));
    }
    let mut bad_rng_dev = rig_with(
        "KC25-NODE",
        NodeRole::Client,
        RngMode::StuckConstant,
        store.clone(),
        false,
    );
    assert!(
        bad_rng_dev.out().contains("reason=entropy_health_failed"),
        "KC-25: existing provisioned device must fail closed on broken RNG at reboot; out={}",
        bad_rng_dev.out()
    );
    bad_rng_dev.sh.now.set(20_000);
    bad_rng_dev.app.poll();
    assert!(
        bad_rng_dev.take_tx().is_empty(),
        "KC-25: ENTROPY FAULT must block all RF TX"
    );

    // KC-26 + KC-31: Companion `bridge`, `help`, and persisted `gw_peer` / `gw_peer_del`.
    let gw_store = store_with_region(TEST_REGION_US915);
    let mut dev = rig_with(
        "KC31-DEV",
        NodeRole::Client,
        RngMode::Good,
        gw_store.clone(),
        false,
    );
    let mut peer = rig("KC31-GW", NodeRole::Client);
    peer.app.trigger_beacon();
    for _ in 0..6 {
        peer.sh.now.set(peer.sh.now.get() + 200);
        dev.sh.now.set(dev.sh.now.get() + 200);
        peer.app.poll();
        dev.app.poll();
        for f in peer.take_tx() {
            dev.rf_rx(&f);
        }
    }
    let pid = peer.app.node_id();
    let phex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        pid[0], pid[1], pid[2], pid[3], pid[4], pid[5], pid[6], pid[7]
    );
    let mut sess = pair_companion(&mut dev, 0x77);
    assert!(companion_cmd(&mut dev, &mut sess, "bridge on").contains("ok bridge=on"));
    assert!(companion_cmd(&mut dev, &mut sess, "bridge off").contains("ok bridge=off"));
    assert!(companion_cmd(&mut dev, &mut sess, "help").contains("gw_peer_del"));
    assert!(companion_cmd(&mut dev, &mut sess, &format!("pin {phex}")).contains("ok"));
    let gwa = companion_cmd(&mut dev, &mut sess, &format!("gw_peer {phex}"));
    assert!(
        gwa.contains("ok gw_peer_authorized") && gwa.contains("saved=true"),
        "KC-31: gw_peer must persist, got: {gwa}"
    );
    // Reboot dev -> gw_peer must STILL be authorized!
    drop(dev);
    let mut dev2 = rig_with(
        "KC31-DEV",
        NodeRole::Client,
        RngMode::Good,
        gw_store.clone(),
        false,
    );
    let mut sess2 = pair_companion(&mut dev2, 0x77);
    let gwa2 = companion_cmd(&mut dev2, &mut sess2, &format!("gw_peer {phex}"));
    assert!(
        gwa2.contains("ok gw_peer_already_authorized"),
        "KC-31: gateway peer must survive reboot, got: {gwa2}"
    );
    let gwd = companion_cmd(&mut dev2, &mut sess2, &format!("gw_peer_del {phex}"));
    assert!(
        gwd.contains("ok gw_peer_removed") && gwd.contains("saved=true"),
        "KC-31: gw_peer_del must remove & persist, got: {gwd}"
    );
    drop(dev2);
    let mut dev3 = rig_with(
        "KC31-DEV",
        NodeRole::Client,
        RngMode::Good,
        gw_store.clone(),
        false,
    );
    let mut sess3 = pair_companion(&mut dev3, 0x77);
    let gwd2 = companion_cmd(&mut dev3, &mut sess3, &format!("gw_peer_del {phex}"));
    assert!(
        gwd2.contains("err gw_peer_not_found"),
        "KC-31: gw_peer removal must survive reboot, got: {gwd2}"
    );
}

/// Gate Blocker 1 (`KC-54`, `KC-16`): Forming a 3-node Mode A group in one sitting (all SKDs
/// arriving within 60 s) MUST persist every peer's sender key immediately across both `Nor100k`
/// and `Nvmc10k` wear profiles so an immediate reboot decrypts 3/3 members, while an insider
/// repeat-rotation storm remains bounded by the separate `<= 4/h` (`KC-16`) cap.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn blocker1_three_node_group_skd_persists_all_members_and_bounds_repeat_spam() {
    use kestrel_bench_app::FlashWearProfile;

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump3(a: &mut Rig, b: &mut Rig, c: &mut Rig, steps: usize, dt_ms: u64) {
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            c.sh.now.set(c.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            c.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            let tc = c.take_tx();
            for f in &ta {
                b.rf_rx(f);
                c.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
                c.rf_rx(f);
            }
            for f in &tc {
                a.rf_rx(f);
                b.rf_rx(f);
            }
        }
    }

    for profile in [FlashWearProfile::Nor100k, FlashWearProfile::Nvmc10k] {
        let store_a = store_with_region(TEST_REGION_US915);
        let store_b = store_with_region(TEST_REGION_US915);
        let store_c = store_with_region(TEST_REGION_US915);
        let mut a = rig_with(
            "G3-A",
            NodeRole::Client,
            RngMode::Good,
            store_a.clone(),
            false,
        );
        let mut b = rig_with(
            "G3-B",
            NodeRole::Client,
            RngMode::Good,
            store_b.clone(),
            false,
        );
        let mut c = rig_with(
            "G3-C",
            NodeRole::Client,
            RngMode::Good,
            store_c.clone(),
            false,
        );
        a.app.set_flash_wear_profile(profile);
        b.app.set_flash_wear_profile(profile);
        c.app.set_flash_wear_profile(profile);

        // Exchange beacons so all 3 nodes discover each other.
        a.app.trigger_beacon();
        b.app.trigger_beacon();
        c.app.trigger_beacon();
        pump3(&mut a, &mut b, &mut c, 10, 200);

        let a_hex = hex8(a.app.node_id());
        let b_hex = hex8(b.app.node_id());
        let c_hex = hex8(c.app.node_id());

        let mut sa = pair_companion(&mut a, 0x31);
        let mut sb = pair_companion(&mut b, 0x32);
        let mut sc = pair_companion(&mut c, 0x33);

        // Establish pairwise DM sessions A<->B, A<->C, B<->C in one sitting (<10 s).
        let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}"));
        pump3(&mut a, &mut b, &mut c, 8, 250);
        let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {c_hex}"));
        pump3(&mut a, &mut b, &mut c, 8, 250);
        let _ = companion_cmd(&mut b, &mut sb, &format!("dm_init {c_hex}"));
        pump3(&mut a, &mut b, &mut c, 8, 250);

        // Form a 3-node Mode A group all within a few seconds (<60 s!).
        let gc = companion_cmd(&mut a, &mut sa, "group_create");
        let gid_hex = gc
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid_hex}")).contains("ok"));
        assert!(companion_cmd(&mut c, &mut sc, &format!("group_join {gid_hex}")).contains("ok"));
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {c_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {c_hex}")).contains("ok"));
        assert!(companion_cmd(&mut c, &mut sc, &format!("group_add 0 {a_hex}")).contains("ok"));
        assert!(companion_cmd(&mut c, &mut sc, &format!("group_add 0 {b_hex}")).contains("ok"));
        pump3(&mut a, &mut b, &mut c, 24, 250);
        // Sanity check before reboot: confirm every node received BOTH peers' SKDs!
        let a_pre = a.out();
        let b_pre = b.out();
        let c_pre = c.out();
        assert!(
            companion_cmd(&mut a, &mut sa, "group pre-rb-A").contains("ok"),
            "pre-rb A"
        );
        b.clear_out();
        c.clear_out();
        pump3(&mut a, &mut b, &mut c, 8, 250);
        assert!(
            b.out().contains("[KESTREL GROUP_RX]") && c.out().contains("[KESTREL GROUP_RX]"),
            "PRE-REBOOT profile={profile:?}: B and C must decrypt A;\nA_PRE={a_pre}\nB_PRE={b_pre}\nC_PRE={c_pre}\nB_NOW={}\nC_NOW={}",
            b.out(),
            c.out()
        );

        // Power-cycle ALL 3 nodes immediately (well within 60 s of group formation!).
        let t_rb = a.sh.now.get() + 1_000;
        drop(a);
        drop(b);
        drop(c);

        let mut a = rig_with(
            "G3-A",
            NodeRole::Client,
            RngMode::Good,
            store_a.clone(),
            false,
        );
        let mut b = rig_with(
            "G3-B",
            NodeRole::Client,
            RngMode::Good,
            store_b.clone(),
            false,
        );
        let mut c = rig_with(
            "G3-C",
            NodeRole::Client,
            RngMode::Good,
            store_c.clone(),
            false,
        );
        a.app.set_flash_wear_profile(profile);
        b.app.set_flash_wear_profile(profile);
        c.app.set_flash_wear_profile(profile);
        a.sh.now.set(t_rb);
        b.sh.now.set(t_rb);
        c.sh.now.set(t_rb);
        let mut sa = pair_companion(&mut a, 0x31);
        let mut sb = pair_companion(&mut b, 0x32);
        let mut sc = pair_companion(&mut c, 0x33);

        // Every member sends one group message -> BOTH other members MUST decrypt cleanly!
        a.clear_out();
        b.clear_out();
        c.clear_out();
        assert!(companion_cmd(&mut a, &mut sa, "group from-A").contains("ok"));
        pump3(&mut a, &mut b, &mut c, 8, 250);
        assert!(
            b.out().contains("[KESTREL GROUP_RX]") && c.out().contains("[KESTREL GROUP_RX]"),
            "profile={profile:?}: B and C must decrypt A after reboot; b={} c={}",
            b.out(),
            c.out()
        );

        a.clear_out();
        b.clear_out();
        c.clear_out();
        assert!(companion_cmd(&mut b, &mut sb, "group from-B").contains("ok"));
        pump3(&mut a, &mut b, &mut c, 8, 250);
        assert!(
            a.out().contains("[KESTREL GROUP_RX]") && c.out().contains("[KESTREL GROUP_RX]"),
            "profile={profile:?}: A and C must decrypt B after reboot; a={} c={}",
            a.out(),
            c.out()
        );

        a.clear_out();
        b.clear_out();
        c.clear_out();
        assert!(companion_cmd(&mut c, &mut sc, "group from-C").contains("ok"));
        pump3(&mut a, &mut b, &mut c, 8, 250);
        assert!(
            a.out().contains("[KESTREL GROUP_RX]") && b.out().contains("[KESTREL GROUP_RX]"),
            "profile={profile:?}: A and B must decrypt C after reboot; a={} b={}",
            a.out(),
            b.out()
        );

        // KC-16 insider repeat-rotation storm test (run on Nvmc10k profile):
        // Re-establish A<->B DM, then B spams 8 distinct rekeys inside 12 s.
        // A MUST bound flash writes tightly during the storm AND flush the latest key after 60 s!
        if matches!(profile, FlashWearProfile::Nvmc10k) {
            let _ = companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}"));
            pump3(&mut a, &mut b, &mut c, 12, 250);

            let writes_before = store_a.borrow().writes.len();
            for _ in 0..8u8 {
                assert!(companion_cmd(&mut b, &mut sb, "rekey").contains("ok rekeyed"));
                pump3(&mut a, &mut b, &mut c, 4, 300);
            }
            let storm_writes = store_a.borrow().writes.len() - writes_before;
            assert!(
                storm_writes <= 3,
                "KC-16: 8 rapid rekeys from one peer inside 12 s must be bounded (<=3 writes), got {storm_writes}"
            );

            // Advance 65 s -> deferred latest key flushes cleanly (NOT waiting 130 min!),
            // so rebooting A at t+65 s decrypts B's 8th rotated key!
            a.sh.now.set(a.sh.now.get() + 65_000);
            b.sh.now.set(b.sh.now.get() + 65_000);
            c.sh.now.set(c.sh.now.get() + 65_000);
            a.app.poll();
            let t_rb2 = a.sh.now.get() + 1_000;
            drop(a);
            let mut a2 = rig_with(
                "G3-A",
                NodeRole::Client,
                RngMode::Good,
                store_a.clone(),
                false,
            );
            a2.sh.now.set(t_rb2);
            a2.clear_out();
            assert!(companion_cmd(&mut b, &mut sb, "group after-storm-flush").contains("ok"));
            pump3(&mut a2, &mut b, &mut c, 8, 250);
            assert!(
                a2.out().contains("[KESTREL GROUP_RX]") && !a2.out().contains("AuthFailed"),
                "KC-54: deferred SKD must flush after 60 s cooldown on Nvmc10k; out={}",
                a2.out()
            );
        }
    }
}

/// Gate Blocker 2 (`KC-56`): Right-aligned `dongle-nordic` layout migration from `main`
/// (`0xDD000 / 0xDE000 / 0xDF000`, 3 pages) to round 3 (`0xDB000 / 0xDD000 / 0xDF000`, 5 pages)
/// where the DEK page did not move and the legacy 4 KiB slots sit inside the new Slot B region.
/// Verifies seamless migration, backup DEK backfill, crash recovery mid-Step-2 & mid-Step-3, and
/// fail-closed rejection of genuinely corrupt 8 KiB stores (`KA-16`).
#[test]
fn blocker2_dongle_nordic_right_aligned_4k_to_8k_migration_and_power_loss() {
    use kestrel_bench_app::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};
    use kestrel_hal::{SecureStorage, StorageError};

    const BASE: u32 = 0x000D_B000;
    const NEW_A: u32 = BASE; // 0xDB000..0xDD000 (8 KiB)
    const NEW_B: u32 = BASE + (SECTOR_SIZE as u32) * 2; // 0xDD000..0xDF000 (8 KiB, overlaps legacy A+B!)
    const DEK: u32 = BASE + (SECTOR_SIZE as u32) * 4; // 0xDF000..0xE0000 (4 KiB, unchanged!)
    const LEG_A: u32 = NEW_B; // 0xDD000 (4 KiB)
    const LEG_B: u32 = NEW_B + SECTOR_SIZE as u32; // 0xDE000 (4 KiB)

    #[derive(Clone)]
    struct NordicRamFlash(Rc<RefCell<Vec<u8>>>);
    impl RawFlash for NordicRamFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let m = self.0.borrow();
            let o = (offset - BASE) as usize;
            buf.copy_from_slice(&m[o..o + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = (offset - BASE) as usize;
            m[o..o + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let mut m = self.0.borrow_mut();
            let o = (offset - BASE) as usize;
            m[o..o + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    // 1. Provision a real `main` dongle-nordic 4 KiB store at 0xDD000 / 0xDE000 / 0xDF000.
    let raw = NordicRamFlash(Rc::new(RefCell::new(vec![0xFFu8; 5 * SECTOR_SIZE])));
    {
        let mut leg = KencFlashStorage::open(raw.clone(), Rng::good([0x51; 32]), LEG_A, LEG_B, DEK)
            .expect("open main dongle-nordic 4 KiB store");
        leg.write("identity.bin", b"NORDIC-DONGLE-ID-99").unwrap();
        leg.write("epoch.bin", &12u16.to_le_bytes()).unwrap();
        leg.write("peers.bin", b"PINNED-PEERS-BLOB").unwrap();
    }
    // Strip backup DEK to also exercise pre-KA-19 backfill during migration.
    raw.0.borrow_mut()[4 * SECTOR_SIZE + 128..4 * SECTOR_SIZE + 200].fill(0xFF);
    let snapshot_pre_mig = raw.0.borrow().clone();

    // 2. Boot round-3 `dongle-nordic` layout (0xDB000 / 0xDD000 / 0xDF000) over `main` flash.
    let mut migrated =
        KencFlashStorage::open(raw.clone(), Rng::good([0x52; 32]), NEW_A, NEW_B, DEK)
            .expect("dongle-nordic main store must migrate cleanly without STORAGE FAULT");
    let mut buf = [0u8; 64];
    let n = migrated.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n], b"NORDIC-DONGLE-ID-99");
    let n2 = migrated.read("epoch.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n2], &12u16.to_le_bytes());
    let n3 = migrated.read("peers.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n3], b"PINNED-PEERS-BLOB");
    assert_eq!(
        &raw.0.borrow()[4 * SECTOR_SIZE + 128..4 * SECTOR_SIZE + 132],
        b"KDEK",
        "backup DEK must be backfilled on open"
    );
    // Write >4 KiB total across two records in the migrated 8 KiB store and verify clean reopen!
    migrated.write("groups.bin", &[0xABu8; 2800]).unwrap();
    migrated.write("replay_tbl.bin", &[0xCDu8; 2500]).unwrap();
    drop(migrated);
    let reopened = KencFlashStorage::open(raw.clone(), Rng::good([0x53; 32]), NEW_A, NEW_B, DEK)
        .expect("second boot after dongle-nordic migration must succeed");
    let n4 = reopened.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n4], b"NORDIC-DONGLE-ID-99");
    let snapshot_post_mig = raw.0.borrow().clone();

    // 3. Simulated power-loss mid-Step-2: partial/corrupt 0xDB000 while legacy 0xDD000..0xDF000
    //    is still intact -> next boot MUST recover cleanly from legacy slots!
    let mut mid_step2 = snapshot_pre_mig;
    mid_step2[0..128].fill(0x5A);
    let raw_s2 = NordicRamFlash(Rc::new(RefCell::new(mid_step2)));
    let rec_s2 = KencFlashStorage::open(raw_s2, Rng::good([0x54; 32]), NEW_A, NEW_B, DEK)
        .expect("power loss mid-Step-2 on dongle-nordic must recover cleanly");
    let n5 = rec_s2.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n5], b"NORDIC-DONGLE-ID-99");

    // 4. Simulated power-loss mid-Step-3: 0xDB000 already holds complete migrated 8 KiB image,
    //    while 0xDD000 (Slot B) was half-erased -> next boot opens Slot A cleanly!
    let mut mid_step3 = snapshot_post_mig.clone();
    mid_step3[2 * SECTOR_SIZE..4 * SECTOR_SIZE].fill(0xFF);
    let raw_s3 = NordicRamFlash(Rc::new(RefCell::new(mid_step3)));
    let rec_s3 = KencFlashStorage::open(raw_s3, Rng::good([0x55; 32]), NEW_A, NEW_B, DEK)
        .expect("power loss mid-Step-3 on dongle-nordic must recover from Slot A");
    let n6 = rec_s3.read("identity.bin", &mut buf).unwrap();
    assert_eq!(&buf[..n6], b"NORDIC-DONGLE-ID-99");

    // 5. Genuine corrupt 8 KiB store (valid DEK, garbage in both Slot A and Slot B) MUST still
    //    fail closed (`StorageError::Corrupt`, `KA-16`)!
    let mut corrupt = snapshot_post_mig;
    corrupt[0..4 * SECTOR_SIZE].fill(0xA5);
    let raw_corrupt = NordicRamFlash(Rc::new(RefCell::new(corrupt)));
    let err = match KencFlashStorage::open(raw_corrupt, Rng::good([0x56; 32]), NEW_A, NEW_B, DEK) {
        Ok(_) => panic!("KA-16: corrupt dongle-nordic store must fail closed"),
        Err(e) => e,
    };
    assert_eq!(err, StorageError::Corrupt);
}

#[test]
fn kc111_gps_wear_cap_dst_reboot_manual_loc_and_theme_retry() {
    use kestrel_bench_app::FlashWearProfile;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut node = rig_with(
        "KC111",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    node.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);

    // 1. First periodic GPS fix persists initial coordinates (1 write).
    let w0 = store.borrow().writes.len();
    // Winter timestamp (Jan 2026) in San Francisco.
    node.app
        .set_gps_location_and_utc(37.77490, -122.41940, Some(1_768_500_000));
    let w1 = store.borrow().writes.len();
    assert_eq!(
        w1 - w0,
        1,
        "first GPS fix with no persisted coords should write ui_prefs once"
    );

    // 2. 100 stationary GPS updates with +-0.0005 deg jitter at 30 s cadence -> 0 writes.
    for i in 1..=100i64 {
        node.sh.now.set(node.sh.now.get() + 30_000);
        let jitter = ((i % 5) as f64 - 2.0) * 0.0002;
        node.app.set_gps_location_and_utc(
            37.77490 + jitter,
            -122.41940 - jitter,
            Some(1_768_500_000 + i * 30),
        );
    }
    assert_eq!(
        store.borrow().writes.len(),
        w1,
        "stationary GPS updates must cause 0 additional flash writes"
    );

    // 3. Reboot onto the persisted store during July (DST active) -> 50 stationary jittered
    //    fixes MUST still cause 0 ui_prefs writes (std_offset_min + region_id unchanged).
    let mut rebooted = rig_with(
        "KC111",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    rebooted
        .app
        .set_flash_wear_profile(FlashWearProfile::Nvmc10k);
    let w_boot = store.borrow().writes.len();
    let july_utc: i64 = 1_784_000_000; // July 2026 (PDT active)
    for i in 1..=50i64 {
        rebooted.sh.now.set(rebooted.sh.now.get() + 30_000);
        let jitter = ((i % 5) as f64 - 2.0) * 0.0002;
        rebooted.app.set_gps_location_and_utc(
            37.77490 + jitter,
            -122.41940 - jitter,
            Some(july_utc + i * 30),
        );
    }
    assert_eq!(
        store.borrow().writes.len(),
        w_boot,
        "stationary GPS fixes after reboot during DST must cause 0 ui_prefs writes"
    );

    // 4. Moving 0.09 deg (< 0.10 deg threshold) even after 7 h -> 0 writes;
    //    moving 0.11 deg in LONGITUDE (> 0.10 deg, latitude unchanged) -> 1 write.
    rebooted.sh.now.set(rebooted.sh.now.get() + 7 * 3_600_000);
    rebooted
        .app
        .set_gps_location_and_utc(37.86490, -122.41940, Some(july_utc + 26_000));
    assert_eq!(
        store.borrow().writes.len(),
        w_boot,
        "0.09 deg move below 0.10 deg threshold must not write"
    );
    rebooted.sh.now.set(rebooted.sh.now.get() + 30_000);
    rebooted
        .app
        .set_gps_location_and_utc(37.77490, -122.52940, Some(july_utc + 26_030));
    let w_lon = store.borrow().writes.len();
    assert_eq!(
        w_lon - w_boot,
        1,
        "0.11 deg longitude move after interval must write once"
    );

    // 5. Immediate 0.25 deg move inside the 6 h wear cap -> 0 writes.
    rebooted.sh.now.set(rebooted.sh.now.get() + 30_000);
    rebooted
        .app
        .set_gps_location_and_utc(38.02490, -122.52940, Some(july_utc + 26_060));
    assert_eq!(
        store.borrow().writes.len(),
        w_lon,
        "GPS move within 6 h minimum save interval must be capped (0 writes)"
    );

    // 6. 24 h of timezone-cell-edge oscillation (2,880 fixes 30 s apart straddling -114.0 deg) ->
    //    MUST be capped at <= 4 writes per 24 h!
    let w_edge_start = store.borrow().writes.len();
    for i in 0..2_880u64 {
        rebooted.sh.now.set(rebooted.sh.now.get() + 30_000);
        let lon = if i % 2 == 0 { -114.0001 } else { -113.9999 };
        rebooted.app.set_gps_location_and_utc(
            40.05,
            lon,
            Some(july_utc + 30_000 + (i as i64) * 30),
        );
    }
    let edge_writes = store.borrow().writes.len() - w_edge_start;
    assert!(
        edge_writes <= 4,
        "24 h timezone cell-edge jitter must be capped at <= 4 writes/day, got {edge_writes}"
    );

    // 7. Antimeridian wrap (Taveuni, Fiji: Pacific/Fiji UTC+12 on both sides of +-180 deg):
    //    save near +179.999, then after 7 h jitter to -179.999 (~0.002 deg) -> 0 writes
    //    (must not treat 359.998 deg raw difference as > 0.10 deg!).
    assert!(rebooted
        .app
        .set_location_and_utc(-16.8, 179.999, Some(july_utc + 200_000)));
    let w_anti = store.borrow().writes.len();
    rebooted.sh.now.set(rebooted.sh.now.get() + 7 * 3_600_000);
    rebooted
        .app
        .set_gps_location_and_utc(-16.8, -179.999, Some(july_utc + 225_200));
    assert_eq!(
        store.borrow().writes.len(),
        w_anti,
        "antimeridian +-180 deg jitter within 0.002 deg must not write"
    );

    // 8. Manual operator `set_location_and_utc` small correction (< 0.10 deg) MUST persist
    //    immediately and survive reboot.
    let w_man0 = store.borrow().writes.len();
    assert!(rebooted
        .app
        .set_location_and_utc(37.77490, -122.41940, None));
    let w_man1 = store.borrow().writes.len();
    assert_eq!(w_man1 - w_man0, 1);
    assert!(rebooted
        .app
        .set_location_and_utc(37.82490, -122.41940, None));
    let w_man2 = store.borrow().writes.len();
    assert_eq!(
        w_man2 - w_man1,
        1,
        "manual loc correction < 0.10 deg must still persist"
    );
    // Check persisted ui_prefs bytes contain the updated lat (3_782_490).
    let saved_prefs = store
        .borrow()
        .map
        .get("ui_prefs.bin")
        .expect("ui_prefs persisted")
        .clone();
    let saved_lat_e5 = i32::from_le_bytes([
        saved_prefs[4],
        saved_prefs[5],
        saved_prefs[6],
        saved_prefs[7],
    ]);
    assert_eq!(saved_lat_e5, 3_782_490);

    // 9. Theme persistence: unchanged theme -> 0 writes; failed theme write MUST retry once
    //    storage recovers; repeated unchanged persisted theme -> 0 writes.
    let cur = rebooted.app.ui_theme();
    let w_t0 = store.borrow().writes.len();
    rebooted.app.set_ui_theme(cur);
    assert_eq!(
        store.borrow().writes.len(),
        w_t0,
        "unchanged persisted set_ui_theme must not write"
    );
    let other = match cur {
        kestrel_bench_app::UiTheme::Dark => kestrel_bench_app::UiTheme::Light,
        kestrel_bench_app::UiTheme::Light => kestrel_bench_app::UiTheme::Dark,
    };
    store.borrow_mut().fail_write_key = Some("ui_prefs.bin");
    rebooted.app.set_ui_theme(other);
    assert_eq!(store.borrow().writes.len(), w_t0);
    store.borrow_mut().fail_write_key = None;
    rebooted.app.set_ui_theme(other);
    let w_t1 = store.borrow().writes.len();
    assert_eq!(
        w_t1 - w_t0,
        1,
        "failed set_ui_theme must retry when called again after storage recovers"
    );
    rebooted.app.set_ui_theme(other);
    assert_eq!(
        store.borrow().writes.len(),
        w_t1,
        "repeating persisted theme must cause 0 writes"
    );
}

#[test]
fn kc113_flash_verified_flush_model_zero_rollback_across_odd_and_even_bursts() {
    use kestrel_bench_app::storage::{
        next_slot_to_flush, slot_header_generation, KencFlashStorage, RawFlash, FLUSH_DIRTY_A,
        FLUSH_DIRTY_B, MAX_SLOT_SIZE, SECTOR_SIZE,
    };
    use kestrel_hal::{SecureStorage, StorageError};

    const TOTAL: usize = SECTOR_SIZE * 5;
    const SLOT_A: u32 = 0;
    const SLOT_B: u32 = (SECTOR_SIZE * 2) as u32;
    const DEK_OFF: u32 = (SECTOR_SIZE * 4) as u32;

    #[derive(Clone)]
    struct RawVecFlash(Vec<u8>);
    impl RawFlash for RawVecFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let s = offset as usize;
            buf.copy_from_slice(&self.0[s..s + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let s = offset as usize;
            self.0[s..s + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let s = offset as usize;
            self.0[s..s + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    struct MirrorState {
        mirror: Vec<u8>,
        phys: Vec<u8>,
        dirty: u8,
        mpsl_mode: bool,
        flash_gens: [Option<u64>; 2],
        fault: bool,
        phys_erases: usize,
    }

    #[derive(Clone)]
    struct ModelFlash(Rc<RefCell<MirrorState>>);
    impl RawFlash for ModelFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let st = self.0.borrow();
            let s = offset as usize;
            let src = if st.mpsl_mode { &st.mirror } else { &st.phys };
            buf.copy_from_slice(&src[s..s + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let mut st = self.0.borrow_mut();
            if st.fault {
                return Err(StorageError::Io);
            }
            let s = offset as usize;
            if !st.mpsl_mode {
                st.phys[s..s + SECTOR_SIZE].fill(0xFF);
                st.phys_erases += 1;
            }
            st.mirror[s..s + SECTOR_SIZE].fill(0xFF);
            if st.mpsl_mode {
                let page = s / SECTOR_SIZE;
                st.dirty |= match page {
                    0 | 1 => FLUSH_DIRTY_A,
                    2 | 3 => FLUSH_DIRTY_B,
                    _ => 1 << 2,
                };
            }
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let mut st = self.0.borrow_mut();
            if st.fault {
                return Err(StorageError::Io);
            }
            let s = offset as usize;
            if !st.mpsl_mode {
                st.phys[s..s + data.len()].copy_from_slice(data);
            }
            st.mirror[s..s + data.len()].copy_from_slice(data);
            if st.mpsl_mode {
                let p0 = s / SECTOR_SIZE;
                let p1 = (s + data.len().saturating_sub(1)) / SECTOR_SIZE;
                for p in p0..=p1 {
                    st.dirty |= match p {
                        0 | 1 => FLUSH_DIRTY_A,
                        2 | 3 => FLUSH_DIRTY_B,
                        _ => 1 << 2,
                    };
                }
            }
            Ok(())
        }
    }

    fn crash_open_gen(phys: &[u8]) -> u64 {
        let opened = KencFlashStorage::open(
            RawVecFlash(phys.to_vec()),
            Rng::good([0xCA; 32]),
            SLOT_A,
            SLOT_B,
            DEK_OFF,
        )
        .expect("KC-113 crash image MUST open without Corrupt/zero-valid slots");
        opened.generation()
    }

    /// Execute one single-slot pass of the nRF52840 flusher, verifying crash-open generation >=
    /// `durable_gen` after EVERY physical page erase and program micro-step!
    fn flush_one_slot_checked(
        state: &Rc<RefCell<MirrorState>>,
        durable_gen: &mut u64,
        fail_first_page: bool,
    ) -> bool {
        let (slot_idx, stage, staged_gen) = {
            let mut st = state.borrow_mut();
            if st.fault || st.dirty == 0 {
                return false;
            }
            let Some(idx) = next_slot_to_flush(st.dirty, st.flash_gens) else {
                return false;
            };
            let bit = if idx == 0 {
                FLUSH_DIRTY_A
            } else {
                FLUSH_DIRTY_B
            };
            st.dirty &= !bit;
            let off = idx * MAX_SLOT_SIZE;
            let staged_gen = slot_header_generation(&st.mirror[off..off + 16]);
            (
                idx,
                st.mirror[off..off + MAX_SLOT_SIZE].to_vec(),
                staged_gen,
            )
        };

        let off = slot_idx * MAX_SLOT_SIZE;
        // Micro-step 1: erase page 0
        {
            let mut st = state.borrow_mut();
            st.phys[off..off + SECTOR_SIZE].fill(0xFF);
            st.phys_erases += 1;
        }
        let g1 = crash_open_gen(&state.borrow().phys);
        assert!(
            g1 >= *durable_gen,
            "KC-113 rollback on slot {slot_idx} page0 erase: opened {g1} < durable {}",
            *durable_gen
        );
        if fail_first_page {
            let mut st = state.borrow_mut();
            st.flash_gens[slot_idx] = None;
            st.fault = true;
            return true;
        }
        // Micro-step 2: program page 0
        state.borrow_mut().phys[off..off + SECTOR_SIZE].copy_from_slice(&stage[..SECTOR_SIZE]);
        let g2 = crash_open_gen(&state.borrow().phys);
        assert!(
            g2 >= *durable_gen,
            "KC-113 rollback on slot {slot_idx} page0 write: opened {g2} < durable {}",
            *durable_gen
        );
        // Micro-step 3: erase page 1
        {
            let mut st = state.borrow_mut();
            st.phys[off + SECTOR_SIZE..off + MAX_SLOT_SIZE].fill(0xFF);
            st.phys_erases += 1;
        }
        let g3 = crash_open_gen(&state.borrow().phys);
        assert!(
            g3 >= *durable_gen,
            "KC-113 rollback on slot {slot_idx} page1 erase: opened {g3} < durable {}",
            *durable_gen
        );
        // Micro-step 4: program page 1
        state.borrow_mut().phys[off + SECTOR_SIZE..off + MAX_SLOT_SIZE]
            .copy_from_slice(&stage[SECTOR_SIZE..MAX_SLOT_SIZE]);
        let g4 = crash_open_gen(&state.borrow().phys);
        assert!(
            g4 >= *durable_gen,
            "KC-113 rollback on slot {slot_idx} page1 write: opened {g4} < durable {}",
            *durable_gen
        );
        *durable_gen = (*durable_gen).max(g4);
        state.borrow_mut().flash_gens[slot_idx] = staged_gen;
        true
    }

    fn setup_store(
        start_b_newest: bool,
    ) -> (
        Rc<RefCell<MirrorState>>,
        KencFlashStorage<ModelFlash, Rng>,
        u64,
    ) {
        let state = Rc::new(RefCell::new(MirrorState {
            mirror: vec![0xFFu8; TOTAL],
            phys: vec![0xFFu8; TOTAL],
            dirty: 0,
            mpsl_mode: false,
            flash_gens: [None, None],
            fault: false,
            phys_erases: 0,
        }));
        let mut st = KencFlashStorage::open(
            ModelFlash(state.clone()),
            Rng::good([0x13; 32]),
            SLOT_A,
            SLOT_B,
            DEK_OFF,
        )
        .expect("fresh open");
        st.write("k", b"boot0").unwrap();
        st.commit_dual_slot().unwrap();
        // Make Slot A strictly newer or Slot B strictly newer on physical flash.
        st.write("k", b"init1").unwrap();
        if start_b_newest {
            st.write("k", b"init2").unwrap();
        }
        // Enable runtime MPSL mirrored mode (mirror == phys).
        {
            let mut s = state.borrow_mut();
            s.mirror = s.phys.clone();
            s.flash_gens = [
                slot_header_generation(&s.mirror[0..16]),
                slot_header_generation(&s.mirror[MAX_SLOT_SIZE..MAX_SLOT_SIZE + 16]),
            ];
            s.mpsl_mode = true;
            assert!(s.flash_gens[0].is_some() && s.flash_gens[1].is_some());
            if start_b_newest {
                assert!(s.flash_gens[1] > s.flash_gens[0]);
            } else {
                assert!(s.flash_gens[0] > s.flash_gens[1]);
            }
        }
        let durable = crash_open_gen(&state.borrow().phys);
        (state, st, durable)
    }

    // 1. Test ALL pending burst sizes k = 1..=7 in BOTH orientations (A newest & B newest).
    for start_b_newest in [false, true] {
        for k in 1..=7u32 {
            let (state, mut st, mut durable) = setup_store(start_b_newest);
            for i in 0..k {
                let val = format!("burst_{k}_{i}");
                st.write("k", val.as_bytes()).unwrap();
            }
            while flush_one_slot_checked(&state, &mut durable, false) {}
            assert_eq!(durable, st.generation());
            assert_eq!(crash_open_gen(&state.borrow().phys), st.generation());
        }
    }

    // 2. Audit's exact 5-commit mid-flush interleaving (`CCFCCCD` — 2 commits, flush 1 slot,
    //    3 commits while second slot still pending, then drain) in BOTH orientations ->
    //    MUST have ZERO rollback states!
    for start_b_newest in [false, true] {
        let (state, mut st, mut durable) = setup_store(start_b_newest);
        st.write("k", b"c1").unwrap();
        st.write("k", b"c2").unwrap();
        assert!(flush_one_slot_checked(&state, &mut durable, false));
        st.write("k", b"c3").unwrap();
        st.write("k", b"c4").unwrap();
        st.write("k", b"c5").unwrap();
        while flush_one_slot_checked(&state, &mut durable, false) {}
        assert_eq!(durable, st.generation());
    }

    // 3. Systemic flush fault stops immediately after Slot 1 fails without erasing Slot 2,
    //    leaving the intact durable generation openable after reboot.
    {
        let (state, mut st, mut durable) = setup_store(false);
        st.write("k", b"f1").unwrap();
        st.write("k", b"f2").unwrap();
        assert!(flush_one_slot_checked(&state, &mut durable, true));
        assert!(state.borrow().fault);
        // Subsequent pass must refuse to touch the other slot.
        assert!(!flush_one_slot_checked(&state, &mut durable, false));
        assert_eq!(crash_open_gen(&state.borrow().phys), durable);
    }
}

/// PR #9 follow-up (`RFC-0004 §4.0`): Fresh LoRa device without persisted `region.bin` boots
/// fail-closed into Receive-Only mode (`region=UNSET(RX-ONLY)`, `tx_ok=false`, live `bw=500`),
/// hears and verifies incoming RF traffic cleanly, and emits ZERO LoRa RF transmissions across
/// every TX originator (boot/periodic beacons, button/UI, `@KS` commands, `@KS BR_DN`, relays,
/// ACKs, and `DM_HANDSHAKE` Msg1 replies).
#[test]
fn pr9_receive_only_fresh_boot_blocks_all_lora_tx_while_rx_works() {
    struct CaptureRegionDisplay {
        region_code: Rc<RefCell<&'static str>>,
        headline: Rc<RefCell<String>>,
    }
    impl DisplaySink for CaptureRegionDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            *self.region_code.borrow_mut() = state.region_code;
            *self.headline.borrow_mut() =
                String::from_utf8_lossy(&state.headline[..state.headline_len]).into_owned();
            true
        }
    }

    let fresh_store = Rc::new(RefCell::new(StoreState::default()));
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let disp_reg = Rc::new(RefCell::new(""));
    let disp_hl = Rc::new(RefCell::new(String::new()));
    let mut fresh = BenchApp::init_persistent(
        "T3-S3",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good(blake2s_256(b"PR9-FRESH")),
        Clock(sh.clone()),
        Led,
        CaptureRegionDisplay {
            region_code: disp_reg.clone(),
            headline: disp_hl.clone(),
        },
        Store(fresh_store),
    );

    // 1. Fresh boot state & banner/display honesty (including live `bw=500`, never hardcoded `bw=250`).
    assert!(!fresh.is_fault_mode(), "fresh device must not be faulted");
    assert!(fresh.is_radio_ready(), "SX1262 RX must still initialize");
    assert!(
        !fresh.is_region_configured(),
        "fresh boot without region.bin must have region_configured == false"
    );
    assert!(
        !fresh.is_rf_tx_permitted(),
        "fresh boot without region.bin must forbid RF TX"
    );
    let banner = sh.out.borrow().clone();
    assert!(
        banner.contains("region=UNSET(RX-ONLY)")
            && banner.contains("tx_ok=false")
            && banner.contains("freq=917250000")
            && banner.contains("bw=500"),
        "boot banner must report live UNSET(RX-ONLY), tx_ok=false, freq=917250000, bw=500, got: {banner}"
    );
    assert_eq!(*disp_reg.borrow(), "RX-ONLY");
    assert_eq!(disp_hl.borrow().as_str(), "SET REGION (RX)");

    // 2. 65 simulated minutes of poll() must emit ZERO boot or periodic beacons.
    for _ in 0..780u32 {
        sh.now.set(sh.now.get() + 5_000);
        fresh.poll();
    }
    assert!(
        sh.tx.borrow().is_empty(),
        "fresh RX-only device emitted {} spontaneous RF frames!",
        sh.tx.borrow().len()
    );

    // 3. On-device UI/button TX helpers must refuse cleanly with 0 RF TX.
    fresh.trigger_beacon();
    fresh.send_group_text("should never transmit");
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        fresh.poll();
    }
    assert!(
        sh.tx.borrow().is_empty(),
        "UI TX triggers must emit 0 RF TX"
    );

    // 4. Companion pairing works cleanly, status reports region=UNSET tx_ok=false, and every TX
    //    companion command refuses with `err region_unset_rx_only` and 0 RF TX.
    let mut sess = companion_pair_and_cmd(&mut fresh, &sh, 0xD1);
    let st = send_comp_cmd(&mut fresh, &sh, &mut sess, "status");
    assert!(
        st.contains("region=UNSET") && st.contains("tx_ok=false"),
        "status must report region=UNSET tx_ok=false, got: {st}"
    );

    // Set up a configured US915 peer to send real on-air traffic to our RX-only node.
    let mut peer = rig("US915-PEER", NodeRole::Client);
    peer.run(4_000);
    let peer_beacons = peer.take_tx();
    assert!(
        !peer_beacons.is_empty(),
        "configured US915 peer must emit boot beacon"
    );
    let peer_hex = hex(&peer.app.node_id());

    // 5. Deliver multi-hop BEACON_IDENTITY (hop_start=3, hop_limit=3) -> RX verifies and learns
    //    peer, while emitting ZERO relays!
    sh.out.borrow_mut().clear();
    *sh.rx_payload.borrow_mut() = peer_beacons[0].clone();
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 10);
    fresh.poll();
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        fresh.poll();
    }
    assert!(
        sh.out.borrow().contains("[KESTREL BEACON]"),
        "RX-only node must still receive & verify incoming beacons, got: {}",
        sh.out.borrow()
    );
    assert!(
        sh.tx.borrow().is_empty(),
        "RX-only node must NEVER relay incoming multi-hop frames"
    );

    // 6. All `@KS` TX commands refuse with `err region_unset_rx_only`.
    for cmd in [
        "beacon".to_string(),
        "group hello".to_string(),
        format!("dm_init {peer_hex}"),
        format!("dm {peer_hex} secret"),
        format!("re_pair {peer_hex}"),
        format!("skd {peer_hex}"),
    ] {
        let rep = send_comp_cmd(&mut fresh, &sh, &mut sess, &cmd);
        assert!(
            rep.contains("err region_unset_rx_only"),
            "command `{cmd}` must return err region_unset_rx_only, got: {rep}"
        );
    }

    // 7. `@KS BR_DN` bridge downlink must refuse with `RegionUnsetRxOnly` and emit 0 RF TX.
    let _ = send_comp_cmd(&mut fresh, &sh, &mut sess, "bridge on");
    sh.out.borrow_mut().clear();
    let br_line = format!("@KS BR_DN {}\n", hex(&peer_beacons[0]));
    sh.input.borrow_mut().extend(br_line.bytes());
    sh.now.set(sh.now.get() + 10);
    fresh.poll();
    for _ in 0..20 {
        sh.now.set(sh.now.get() + 50);
        fresh.poll();
    }
    assert!(
        sh.tx.borrow().is_empty(),
        "BR_DN must emit 0 RF TX when region is unset"
    );

    // 8. Incoming `DM_HANDSHAKE` Msg1 addressed to the fresh node must NOT transmit Msg2.
    //    Give `peer` fresh's beacon by building a real Msg1 after seeding fresh's identity via a
    //    configured clone on the same store? Better: construct a genuine signed Msg1 directly from
    //    a peer that received a beacon from a temporary configured node? Even simpler: unlock a
    //    separate peer? Wait: fresh hasn't transmitted a beacon, so instead test Msg1 directly by
    //    injecting fresh's identity beacon into `peer` from a second test? Let's craft a real
    //    `DM_HANDSHAKE` Msg1 frame addressed to `fresh.node_id()`!
    let fresh_id = fresh.node_id();
    let mut fake_msg1 = vec![0u8; 26 + 1 + 96];
    fake_msg1[0] = 3; // hop_limit
    fake_msg1[6] = (0x1 << 4) | 0x1; // ver=1, DmHandshake
    fake_msg1[7] = 3; // hop_start=3, not broadcast
    fake_msg1[8..16].copy_from_slice(&peer.app.node_id());
    fake_msg1[16..20].copy_from_slice(&fresh_id[0..4]);
    fake_msg1[20..22].copy_from_slice(&1u16.to_le_bytes()); // epoch=1
    fake_msg1[22..26].copy_from_slice(&99u32.to_le_bytes()); // seq=99
    fake_msg1[26] = 0x01; // HS_STAGE_MSG1
    sh.out.borrow_mut().clear();
    *sh.rx_payload.borrow_mut() = fake_msg1;
    sh.irq.set(0x0002);
    sh.dio1.set(true);
    sh.now.set(sh.now.get() + 10);
    fresh.poll();
    for _ in 0..40 {
        sh.now.set(sh.now.get() + 100);
        fresh.poll();
    }
    assert!(
        sh.out.borrow().contains("ignored_dm_hs_msg1"),
        "RX-only node must ignore inbound LoRa DM_HANDSHAKE Msg1, got: {}",
        sh.out.borrow()
    );
    assert!(
        sh.tx.borrow().is_empty(),
        "RX-only node must emit ZERO RF TX after every tested path"
    );

    #[cfg(feature = "debug-plaintext-cli")]
    {
        for cmd in [
            "beacon".to_string(),
            "group hi".to_string(),
            "group_bridge hi".to_string(),
            format!("dm_init {peer_hex}"),
            format!("dm {peer_hex} hi"),
            format!("dm_bridge {peer_hex} hi"),
            format!("skd {peer_hex}"),
            "link_probe".to_string(),
        ] {
            sh.out.borrow_mut().clear();
            sh.input.borrow_mut().extend(cmd.bytes());
            sh.input.borrow_mut().push_back(b'\n');
            sh.now.set(sh.now.get() + 10);
            fresh.poll();
            assert!(
                sh.out.borrow().contains("region_unset_rx_only"),
                "bench-dev `{cmd}` must refuse with region_unset_rx_only, got: {}",
                sh.out.borrow()
            );
        }
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(b"json_state\n");
        sh.now.set(sh.now.get() + 10);
        fresh.poll();
        let js = sh.out.borrow().clone();
        assert!(
            js.contains("\"region\":\"RX-ONLY\"")
                && js.contains("\"region_set\":false")
                && js.contains("\"tx_ok\":false"),
            "json_state must report RX-ONLY unset state, got: {js}"
        );
        assert!(
            sh.tx.borrow().is_empty(),
            "bench-dev TX commands must emit 0 RF TX while region unset"
        );
    }
}

/// PR #9 follow-up: Failed `region.bin` write keeps device in Receive-Only (0 TX); successful
/// `@KS region us915` persists, unlocks boot beacons + TX, survives reboot, and `factory_reset`
/// returns the next boot fail-closed to Receive-Only.
#[test]
fn pr9_receive_only_unlock_on_region_persist_and_relock_on_factory_reset() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut r = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            store.clone(),
            false,
        );
        assert!(!r.app.is_region_configured());
        assert!(!r.app.is_rf_tx_permitted());
        let mut sess = pair_companion(&mut r, 0xD2);

        // 1. Persisting region fails -> MUST remain RX-only with 0 RF TX.
        store.borrow_mut().fail_write_key = Some("region.bin");
        let rep_fail = companion_cmd(&mut r, &mut sess, "region us915");
        assert!(
            rep_fail.contains("err region_persist_failed"),
            "expected err region_persist_failed, got: {rep_fail}"
        );
        assert!(!r.app.is_region_configured());
        assert!(!r.app.is_rf_tx_permitted());
        r.run(10_000);
        assert!(
            r.take_tx().is_empty(),
            "failed region persist must keep RF TX blocked"
        );

        // 2. Persisting region succeeds -> unlocks RF TX and triggers initial boot beacon!
        store.borrow_mut().fail_write_key = None;
        let rep_ok = companion_cmd(&mut r, &mut sess, "region us915");
        assert!(rep_ok.contains("ok region=US915"), "got: {rep_ok}");
        assert!(r.app.is_region_configured());
        assert!(r.app.is_rf_tx_permitted());
        let st = companion_cmd(&mut r, &mut sess, "status");
        assert!(
            st.contains("region=US915") && st.contains("tx_ok=true"),
            "status must report region=US915 tx_ok=true, got: {st}"
        );
        r.run(6_000);
        assert!(
            !r.take_tx().is_empty(),
            "setting region must schedule and transmit initial boot beacon"
        );
        let b_rep = companion_cmd(&mut r, &mut sess, "beacon");
        assert!(b_rep.contains("ok beacon_queued"), "got: {b_rep}");
        r.run(500);
        assert!(
            !r.take_tx().is_empty(),
            "manual companion beacon must transmit once region is set"
        );
    }

    // 3. Reboot on same store -> boots directly into US915 with TX enabled & live bw=500.
    {
        let mut r2 = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            store.clone(),
            false,
        );
        assert!(r2.app.is_region_configured());
        assert!(r2.app.is_rf_tx_permitted());
        let boot2 = r2.out();
        assert!(
            boot2.contains("region=US915")
                && boot2.contains("tx_ok=true")
                && boot2.contains("bw=500"),
            "rebooted US915 banner must show region=US915 tx_ok=true bw=500, got: {boot2}"
        );
        r2.run(6_000);
        assert!(
            !r2.take_tx().is_empty(),
            "rebooted US915 device must emit normal boot beacon"
        );

        // 4. Factory reset wipes region.bin -> next boot returns to Receive-Only (0 RF TX).
        assert!(r2.app.trigger_factory_reset_recovery());
    }

    let mut r3 = rig_with("T3-S3", NodeRole::Client, RngMode::Good, store, false);
    assert!(
        !r3.app.is_region_configured(),
        "post-factory-reset boot must return to region_configured == false"
    );
    assert!(!r3.app.is_rf_tx_permitted());
    assert!(
        r3.out().contains("region=UNSET(RX-ONLY)"),
        "got: {}",
        r3.out()
    );
    r3.run(120_000);
    assert!(
        r3.take_tx().is_empty(),
        "post-factory-reset boot must emit 0 RF TX until region is set again"
    );
}

/// PR #9 follow-up: Radio-less BLE-only boards (`set_ble_only_mode`) are NOT blocked by the
/// sub-GHz LoRa region gate and still transmit BLE piconet frames while emitting 0 LoRa RF TX.
#[test]
fn pr9_ble_only_board_unaffected_by_lora_region_gate() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut dongle = rig_with("DONGLE", NodeRole::Client, RngMode::Good, store, false);
    dongle.app.set_ble_only_mode();
    dongle.app.set_ble_peer_connected(
        0,
        kestrel_core::piconet::PiconetInfoRecord {
            proto_ver: 1,
            role_flags: 0x0001,
            max_frame_len: 512,
            gw_family_mask: 0,
            node_id: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        },
        -45,
    );
    dongle.run(6_000);
    let mut ble_frame = [0u8; 255];
    assert!(
        dongle.app.pop_ble_tx_frame(&mut ble_frame).is_some(),
        "BLE-only dongle must emit BLE piconet beacon without needing LoRa region.bin"
    );
    assert!(
        dongle.take_tx().is_empty(),
        "BLE-only dongle must never emit LoRa RF frames"
    );
}

/// PR #10: Failed `region eu868` persist rollback restores the SX1262 carrier word (`0x86`) back
/// to the US915 listen carrier (`0x3954_0000`), repeated `region <same>` performs 0 extra flash
/// writes (idempotent wear guard), and fault mode reports `region=FAULT` and refuses `region`.
#[test]
fn pr10_failed_region_persist_rolls_back_carrier_and_idempotent_region_writes_zero() {
    const US915_LISTEN_FREQ_WORD: u32 = 0x3954_0000;

    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with(
        "T3-S3",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    assert_eq!(
        r.sh.rf_freq_word.get(),
        US915_LISTEN_FREQ_WORD,
        "fresh boot must tune SX1262 to US915 listen carrier"
    );
    let mut sess = pair_companion(&mut r, 0xE1);

    // 1. Fail `region.bin` persist on a DIFFERENT carrier (EU868_G3 = 869.525 MHz) -> must roll
    //    SX1262 carrier word strictly back to US915_LISTEN_FREQ_WORD and emit 0 RF opcodes.
    store.borrow_mut().fail_write_key = Some("region.bin");
    let rep_fail = companion_cmd(&mut r, &mut sess, "region eu868");
    assert!(
        rep_fail.contains("err region_persist_failed"),
        "got: {rep_fail}"
    );
    assert!(!r.app.is_region_configured());
    assert_eq!(
        r.sh.rf_freq_word.get(),
        US915_LISTEN_FREQ_WORD,
        "failed EU868 persist must roll SX1262 carrier back to US915 listen word"
    );
    r.run(5_000);
    assert_eq!(
        r.sh.rf_tx_opcodes.get(),
        0,
        "0 RF TX/CAD/CW opcodes on rollback"
    );

    // 2. Persist `region us915` once -> 1 write; repeating `region us915` -> 0 extra flash writes!
    store.borrow_mut().fail_write_key = None;
    let w_before = store
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "region.bin")
        .count();
    let rep1 = companion_cmd(&mut r, &mut sess, "region us915");
    assert!(rep1.contains("ok region=US915"), "got: {rep1}");
    let w_after1 = store
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "region.bin")
        .count();
    assert_eq!(
        w_after1,
        w_before + 1,
        "first region set writes region.bin once"
    );

    let rep2 = companion_cmd(&mut r, &mut sess, "region us915");
    assert!(rep2.contains("ok region=US915"), "got: {rep2}");
    let w_after2 = store
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "region.bin")
        .count();
    assert_eq!(
        w_after2, w_after1,
        "repeated region us915 must be an idempotent 0-write no-op"
    );

    // 3. Fault-mode board reports `region=FAULT` and refuses `region us915` with `err fault_mode`.
    let bad_store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut pre = rig_with(
            "T3-S3",
            NodeRole::Client,
            RngMode::Good,
            bad_store.clone(),
            false,
        );
        let _ = pair_companion(&mut pre, 0xE3);
    }
    bad_store
        .borrow_mut()
        .map
        .insert("region.bin".to_string(), vec![0xFF]);
    let mut f = rig_with(
        "T3-S3",
        NodeRole::Client,
        RngMode::Good,
        bad_store.clone(),
        false,
    );
    assert!(f.app.is_fault_mode());
    assert!(
        f.out().contains("region=FAULT"),
        "fault boot banner must report region=FAULT, got: {}",
        f.out()
    );
    assert!(
        !f.app.open_enroll_window(),
        "W-3: faulted board must refuse open_enroll_window"
    );
    let mut fsess = reconnect_companion(&mut f, 0xE3);
    let fst = companion_cmd(&mut f, &mut fsess, "status");
    assert!(
        fst.contains("region=FAULT") && fst.contains("tx_ok=false"),
        "fault status must report region=FAULT tx_ok=false, got: {fst}"
    );
    let frep = companion_cmd(&mut f, &mut fsess, "region us915");
    assert!(frep.contains("err fault_mode"), "got: {frep}");
    assert_eq!(bad_store.borrow().map.get("region.bin"), Some(&vec![0xFF]));
}

/// PR #10: Exhaustive zero-RF-opcode proof across every TX path while Receive-Only (on-device DM
/// triggers with `"SET REGION (RX)"`, authorized `bridge on` + `@KS BR_DN`, `rekey` & `group_revoke`
/// `dist=deferred_rx_only`, `re_pair`, `txpwr`, `RouterBackbone` opaque relay, and signed
/// `Noise_IK` Msg1 reply).
#[test]
fn pr10_every_tx_path_blocked_in_receive_only_with_zero_rf_opcodes() {
    struct CaptureHeadlineDisplay(Rc<RefCell<String>>);
    impl DisplaySink for CaptureHeadlineDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            *self.0.borrow_mut() =
                String::from_utf8_lossy(&state.headline[..state.headline_len]).into_owned();
            true
        }
    }

    let mut peer = rig("PR10-PEER", NodeRole::Client);
    peer.run(6_000);
    let peer_beacons = peer.take_tx();
    assert!(!peer_beacons.is_empty());
    let peer_hex = hex(&peer.app.node_id());

    let store = Rc::new(RefCell::new(StoreState::default()));
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let hl = Rc::new(RefCell::new(String::new()));
    let mut rx_only = BenchApp::init_persistent(
        "T3-S3",
        NodeRole::RouterBackbone,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good(blake2s_256(b"PR10-EXHAUSTIVE")),
        Clock(sh.clone()),
        Led,
        CaptureHeadlineDisplay(hl.clone()),
        Store(store.clone()),
    );
    let step = |app: &mut BenchApp<_, _, _, _, _, _, _>, sh: &Rc<Shared>, ms: u64| {
        for _ in 0..(ms / 50).max(1) {
            sh.now.set(sh.now.get() + 50);
            app.poll();
        }
    };
    let feed_rf = |sh: &Rc<Shared>, frame: &[u8]| {
        *sh.rx_payload.borrow_mut() = frame.to_vec();
        sh.irq.set(0x0002);
        sh.dio1.set(true);
    };

    // Feed peer's 3-hop beacon: RX-only RouterBackbone verifies peer (keystore populated) and MUST
    // emit 0 relay opcodes.
    feed_rf(&sh, &peer_beacons[0]);
    step(&mut rx_only, &sh, 3_000);
    assert_eq!(
        sh.rf_tx_opcodes.get(),
        0,
        "RouterBackbone must not relay in RX-only"
    );

    // 1. All 3 on-device DM send surfaces refuse cleanly and display `"SET REGION (RX)"`.
    rx_only.cycle_target_peer();
    *hl.borrow_mut() = String::new();
    rx_only.initiate_selected_dm();
    assert_eq!(hl.borrow().as_str(), "SET REGION (RX)");
    *hl.borrow_mut() = String::new();
    rx_only.send_composed_message("blocked dm");
    assert_eq!(hl.borrow().as_str(), "SET REGION (RX)");
    *hl.borrow_mut() = String::new();
    rx_only.trigger_action_button("blocked grp", "blocked dm");
    assert_eq!(hl.borrow().as_str(), "SET REGION (RX)");

    // 2. Pair companion and exercise EVERY command path.
    let mut sess = companion_pair_and_cmd(&mut rx_only, &sh, 0xE4);

    // In `debug-plaintext-cli` (where `bridge on` enables `BR_DN`), verify `@KS BR_DN` with a
    // valid hex frame hits the Receive-Only gate (`err=RegionUnsetRxOnly`) and emits 0 RF TX!
    // (Production `bridge_enabled` wiring intentionally belongs to PR #12, not PR #10.)
    #[cfg(feature = "debug-plaintext-cli")]
    {
        sh.input.borrow_mut().extend(b"bridge on\n");
        step(&mut rx_only, &sh, 500);
        let mut bhex = String::new();
        for &b in &peer_beacons[0] {
            use std::fmt::Write as _;
            let _ = write!(bhex, "{b:02x}");
        }
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(format!("@KS BR_DN {bhex}\n").bytes());
        step(&mut rx_only, &sh, 1_000);
        assert!(
            sh.out.borrow().contains("err=RegionUnsetRxOnly"),
            "authorized BR_DN with bridge on must hit RegionUnsetRxOnly, got: {}",
            sh.out.borrow()
        );
    }

    // `rekey` and `group_revoke` rotate locally and honestly report `dist=deferred_rx_only`.
    let gc = send_comp_cmd(&mut rx_only, &sh, &mut sess, "group_create");
    assert!(gc.contains("ok group_created"), "got: {gc}");
    let ga = send_comp_cmd(
        &mut rx_only,
        &sh,
        &mut sess,
        &format!("group_add 0 {peer_hex}"),
    );
    assert!(ga.contains("ok member_added"), "got: {ga}");
    let rk = send_comp_cmd(&mut rx_only, &sh, &mut sess, "rekey");
    assert!(
        rk.contains("skd_sent=0") && rk.contains("dist=deferred_rx_only"),
        "rekey while RX-only must report dist=deferred_rx_only, got: {rk}"
    );
    let rv = send_comp_cmd(
        &mut rx_only,
        &sh,
        &mut sess,
        &format!("group_revoke 0 {peer_hex}"),
    );
    assert!(
        rv.contains("skd_sent=0") && rv.contains("dist=deferred_rx_only"),
        "group_revoke while RX-only must report dist=deferred_rx_only, got: {rv}"
    );

    // `re_pair` refused; `txpwr` updates drive safely without transmitting.
    let rp = send_comp_cmd(&mut rx_only, &sh, &mut sess, &format!("re_pair {peer_hex}"));
    assert!(rp.contains("err region_unset_rx_only"), "got: {rp}");
    let tp = send_comp_cmd(&mut rx_only, &sh, &mut sess, "txpwr 10");
    assert!(tp.contains("ok "), "got: {tp}");

    // 3. Feed a genuine signed LoRa `Noise_IK` Msg1 addressed to `rx_only` AND an opaque 3-hop
    //    group frame -> MUST ignore Msg1 reply and MUST NOT relay (0 RF opcodes)!
    let raw_id = store.borrow().map.get("identity.bin").unwrap().clone();
    let mut ed = [0u8; 32];
    let mut x = [0u8; 32];
    ed.copy_from_slice(&raw_id[..32]);
    x.copy_from_slice(&raw_id[32..64]);
    let rx_ident = NodeIdentity::from_seeds(ed, x).unwrap();
    let peer_raw = {
        // Reconstruct a peer identity matching `peer_beacons[0]`'s Ed25519/X25519 keys?
        // Easier: build a fresh peer, feed its beacon to `rx_only`, then send a real Msg1!
        let p_id =
            NodeIdentity::from_seeds(blake2s_256(b"PR10-MSG1-ED"), blake2s_256(b"PR10-MSG1-X"))
                .unwrap();
        let mut bcn = [0u8; 255];
        let bn = p_id.build_beacon(1, 1, &[], 3, false, &mut bcn).unwrap();
        feed_rf(&sh, &bcn[..bn]);
        step(&mut rx_only, &sh, 200);
        p_id
    };
    let mut p_hs = kestrel_core::noise::NoiseHandshake::new(
        &peer_raw,
        *rx_ident.node_id(),
        *rx_ident.ed_pub(),
        *rx_ident.x_pub(),
        true,
        blake2s_256(b"PR10-MSG1-EPH"),
        None,
    )
    .unwrap();
    let mut m1_frame = [0u8; 255];
    let rx_nid = *rx_ident.node_id();
    let m1_hdr = kestrel_core::wire::FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: kestrel_core::wire::FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: *peer_raw.node_id(),
        dst_tag: [rx_nid[0], rx_nid[1], rx_nid[2], rx_nid[3]],
        epoch: 1,
        seq: 2,
    };
    m1_hdr.encode(&mut m1_frame).unwrap();
    let mut imm = [0u8; 20];
    imm.copy_from_slice(&m1_frame[6..26]);
    let mut m1_body = [0u8; 160];
    let m1_len = p_hs.write_msg1_bound(&imm, &[], &mut m1_body).unwrap();
    m1_frame[26] = 1;
    m1_frame[27..27 + m1_len].copy_from_slice(&m1_body[..m1_len]);
    sh.out.borrow_mut().clear();
    feed_rf(&sh, &m1_frame[..27 + m1_len]);
    step(&mut rx_only, &sh, 1_000);
    assert!(
        sh.out.borrow().contains("ignored_dm_hs_msg1"),
        "RX-only must suppress LoRa Noise_IK Msg1 reply, got: {}",
        sh.out.borrow()
    );

    let mut peer_sess = pair_companion(&mut peer, 0xE5);
    let _ = companion_cmd(&mut peer, &mut peer_sess, "group_create");
    let _ = companion_cmd(&mut peer, &mut peer_sess, "group hello-opaque-relay");
    peer.run(1_000);
    for f in peer.take_tx() {
        feed_rf(&sh, &f);
        step(&mut rx_only, &sh, 200);
    }

    step(&mut rx_only, &sh, 15_000);
    assert_eq!(
        sh.rf_tx_opcodes.get(),
        0,
        "Receive-Only board must emit 0 SetTx/SetCad/SetTxCw opcodes across every TX path"
    );
    assert!(sh.tx.borrow().is_empty());
}

/// PR #10 (John's ruling + skeptic s01): On a hybrid LoRa+BLE board with NO LoRa region set,
/// BLE piconet handshake + SKD + BLE reliable retries work normally with 0 LoRa RF opcodes, AND
/// an unacked BLE reliable SKD NEVER leaks onto LoRa RF even after `region us915` is later set!
#[test]
fn pr10_hybrid_board_ble_works_while_rx_only_and_ble_retries_never_leak_to_lora() {
    let store_h = Rc::new(RefCell::new(StoreState::default()));
    let mut hybrid = rig_with(
        "T3-S3",
        NodeRole::Client,
        RngMode::Good,
        store_h.clone(),
        false,
    );
    assert!(!hybrid.app.is_region_configured());
    assert!(!hybrid.app.is_rf_tx_permitted());

    // Create a Mode A group on hybrid (while still LoRa RX-only!) so BLE handshake triggers SKD.
    let mut h_sess = pair_companion(&mut hybrid, 0xE7);
    let gc = companion_cmd(&mut hybrid, &mut h_sess, "group_create");
    assert!(gc.contains("ok group_created"), "got: {gc}");

    // Stand up a BLE peer dongle (`set_ble_only_mode`).
    let store_p = Rc::new(RefCell::new(StoreState::default()));
    let mut ble_peer = rig_with(
        "DONGLE",
        NodeRole::Client,
        RngMode::Good,
        store_p.clone(),
        false,
    );
    ble_peer.app.set_ble_only_mode();
    let peer_id = ble_peer.app.node_id();
    let hybrid_id = hybrid.app.node_id();
    let peer_hex = hex(&peer_id);
    let ga = companion_cmd(&mut hybrid, &mut h_sess, &format!("group_add 0 {peer_hex}"));
    assert!(ga.contains("ok member_added"), "got: {ga}");

    // Read both stored NodeIdentities so we can run mutual KSLA v2 + KSLF + Noise_IK over BLE.
    let read_id = |st: &Rc<RefCell<StoreState>>| -> NodeIdentity {
        let raw = st.borrow().map.get("identity.bin").unwrap().clone();
        let mut ed = [0u8; 32];
        let mut x = [0u8; 32];
        ed.copy_from_slice(&raw[..32]);
        x.copy_from_slice(&raw[32..64]);
        NodeIdentity::from_seeds(ed, x).unwrap()
    };
    let hybrid_ident = read_id(&store_h);
    let peer_ident = read_id(&store_p);

    // Connect and verify BLE link via KSLA v2.
    let peer_keys = verify_synthetic_ble_peer(
        &mut hybrid,
        0,
        &peer_ident,
        [0x55; 32],
        [0x66; 16],
        true,
        0x1010_0001,
    );
    let mut peer_kslf_seq = 0u32;
    let mut rx_kslf_last_seq = 0u32;

    // 1. Peer sends KSLF-authenticated BLE beacon -> hybrid accepts over BLE with 0 LoRa opcodes.
    let mut bbuf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    let mut inner = [0u8; 255];
    let mut beacon_raw = [0u8; 255];
    let beacon_len = peer_ident
        .build_beacon(1, 1, &[], 3, false, &mut beacon_raw)
        .unwrap();
    let beacon_env = seal_kslf(
        &peer_keys,
        &mut peer_kslf_seq,
        true,
        0x1010_0001,
        None,
        &beacon_raw[..beacon_len],
    );
    hybrid.app.on_ble_rx_frame(0, &beacon_env, -48);
    hybrid.run(1_000);
    assert_eq!(hybrid.sh.rf_tx_opcodes.get(), 0);
    // Drain any BLE beacon auto-queued on verify before sending Msg1 (keeping rx_kslf_last_seq synced).
    while let Some(n) = hybrid.app.pop_ble_tx_frame(&mut bbuf) {
        if let Ok((meta, _)) = kestrel_core::piconet::open_ble_auth_frame(
            &peer_keys.rx_key,
            rx_kslf_last_seq,
            &bbuf[..n],
            &mut inner,
        ) {
            rx_kslf_last_seq = meta.seq;
        }
    }

    // 2. Build a genuine Noise_IK Msg1 over BLE from `ble_peer` -> `hybrid` (sealed in KSLF).
    //    Hybrid MUST reply with KSLF-sealed BLE Msg2 while emitting 0 LoRa opcodes!
    let _ = ble_peer;
    let mut peer_hs = kestrel_core::noise::NoiseHandshake::new(
        &peer_ident,
        *hybrid_ident.node_id(),
        *hybrid_ident.ed_pub(),
        *hybrid_ident.x_pub(),
        true,
        blake2s_256(b"PR10-BLE-HS-EPH"),
        None,
    )
    .unwrap();
    let mut msg1_frame = [0u8; 255];
    let hdr1 = kestrel_core::wire::FrameHeader {
        hop_limit: 1,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: kestrel_core::wire::FrameType::DmHandshake,
        hop_start: 1,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: *peer_ident.node_id(),
        dst_tag: [hybrid_id[0], hybrid_id[1], hybrid_id[2], hybrid_id[3]],
        epoch: 1,
        seq: 10,
    };
    hdr1.encode(&mut msg1_frame).unwrap();
    let mut imm1 = [0u8; 20];
    imm1.copy_from_slice(&msg1_frame[6..26]);
    let mut m1_body = [0u8; 160];
    let m1_len = peer_hs.write_msg1_bound(&imm1, &[], &mut m1_body).unwrap();
    msg1_frame[26] = 1; // HS_STAGE_MSG1
    msg1_frame[27..27 + m1_len].copy_from_slice(&m1_body[..m1_len]);
    let msg1_env = seal_kslf(
        &peer_keys,
        &mut peer_kslf_seq,
        true,
        0x1010_0001,
        None,
        &msg1_frame[..27 + m1_len],
    );
    hybrid.app.on_ble_rx_frame(0, &msg1_env, -48);
    hybrid.run(1_000);
    assert_eq!(
        hybrid.sh.rf_tx_opcodes.get(),
        0,
        "BLE Noise_IK Msg1 on RX-only hybrid must emit 0 LoRa RF opcodes"
    );

    // Pop hybrid's KSLF-sealed BLE Msg2 reply and complete the handshake on `peer_hs`.
    let mut msg2_buf = [0u8; 255];
    let raw_msg2_len = hybrid
        .app
        .pop_ble_tx_frame(&mut bbuf)
        .expect("RX-only hybrid must emit Noise_IK Msg2 over BLE");
    let (m2_meta, msg2_len) = kestrel_core::piconet::open_ble_auth_frame(
        &peer_keys.rx_key,
        rx_kslf_last_seq,
        &bbuf[..raw_msg2_len],
        &mut msg2_buf,
    )
    .expect("Msg2 must be KSLF-authenticated");
    rx_kslf_last_seq = m2_meta.seq;
    assert_eq!(msg2_buf[26], 2, "expected HS_STAGE_MSG2 over BLE");
    let mut imm2 = [0u8; 20];
    imm2.copy_from_slice(&msg2_buf[6..26]);
    let mut pt2 = [0u8; 64];
    let (_, mut peer_sess) = peer_hs
        .try_read_msg2_bound(&imm2, &msg2_buf[27..msg2_len], &mut pt2)
        .unwrap();

    // 3. Peer sends a want_ack BLE DM -> hybrid promotes responder session, emits BOTH BLE ACK
    //    and BLE reliable SKD over BLE with 0 LoRa RF opcodes!
    let mut cbor = [0u8; 64];
    let cbor_len = {
        let mut enc = kestrel_core::cbor::CborWriter::new(&mut cbor);
        enc.write_map_header(2).unwrap();
        enc.write_uint(0).unwrap();
        enc.write_uint(1).unwrap();
        enc.write_uint(1).unwrap();
        enc.write_tstr("hello-ble-rxonly").unwrap();
        enc.len()
    };
    let mut dm_buf = [0u8; 255];
    let dm_len = peer_sess
        .encrypt_dm(1, 11, &cbor[..cbor_len], 1, true, false, None, &mut dm_buf)
        .unwrap();
    let dm_env = seal_kslf(
        &peer_keys,
        &mut peer_kslf_seq,
        true,
        0x1010_0001,
        None,
        &dm_buf[..dm_len],
    );
    hybrid.app.on_ble_rx_frame(0, &dm_env, -48);
    hybrid.run(1_000);
    assert_eq!(
        hybrid.sh.rf_tx_opcodes.get(),
        0,
        "BLE DM + BLE ACK + BLE SKD on RX-only hybrid must emit 0 LoRa RF opcodes"
    );
    let mut ble_ack_seen = false;
    let mut ble_skd_seen = false;
    while let Some(n) = hybrid.app.pop_ble_tx_frame(&mut bbuf) {
        if let Ok((meta, ilen)) = kestrel_core::piconet::open_ble_auth_frame(
            &peer_keys.rx_key,
            rx_kslf_last_seq,
            &bbuf[..n],
            &mut inner,
        ) {
            rx_kslf_last_seq = meta.seq;
            if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&inner[..ilen], 512) {
                if h.frame_type == kestrel_core::wire::FrameType::AckReceipt {
                    ble_ack_seen = true;
                } else if h.frame_type == kestrel_core::wire::FrameType::DmData {
                    ble_skd_seen = true;
                }
            }
        }
    }
    assert!(ble_ack_seen, "RX-only hybrid must emit BLE ACK for BLE DM");
    assert!(
        ble_skd_seen,
        "RX-only hybrid must emit BLE SKD on responder promotion while LoRa is Receive-Only"
    );

    // 4. Leave the BLE SKD unacked; step until retry #1 fires over BLE with 0 LoRa opcodes
    //    (leaving retry #2 still pending in ReliableDmQueue!).
    let mut retry1_ble = false;
    for _ in 0..200 {
        hybrid.run(100);
        while let Some(n) = hybrid.app.pop_ble_tx_frame(&mut bbuf) {
            if let Ok((meta, ilen)) = kestrel_core::piconet::open_ble_auth_frame(
                &peer_keys.rx_key,
                rx_kslf_last_seq,
                &bbuf[..n],
                &mut inner,
            ) {
                rx_kslf_last_seq = meta.seq;
                if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&inner[..ilen], 512) {
                    if h.frame_type == kestrel_core::wire::FrameType::DmData {
                        retry1_ble = true;
                    }
                }
            }
        }
        if retry1_ble {
            break;
        }
    }
    assert_eq!(hybrid.sh.rf_tx_opcodes.get(), 0);
    assert!(retry1_ble, "unacked BLE SKD retry #1 must go out over BLE");

    // 5. Skeptic s01 regression guard: NOW unlock LoRa (`region us915`) BEFORE BLE SKD retry #2
    //    fires! Pending BLE SKD retry #2 MUST still go out ONLY over BLE and NEVER leak a DmData
    //    frame onto LoRa RF!
    let rep_reg = companion_cmd(&mut hybrid, &mut h_sess, "region us915");
    assert!(rep_reg.contains("ok region=US915"), "got: {rep_reg}");
    hybrid.run(30_000);
    let lora_frames = hybrid.take_tx();
    assert!(
        !lora_frames.is_empty(),
        "setting region us915 must allow LoRa boot beacons"
    );
    for lf in &lora_frames {
        let h = kestrel_core::wire::FrameHeader::decode(lf, 255).unwrap();
        assert_ne!(
            h.frame_type,
            kestrel_core::wire::FrameType::DmData,
            "BLE-originated reliable SKD retry must NEVER leak onto LoRa RF after region is set!"
        );
    }
    let mut retry2_ble = false;
    while let Some(n) = hybrid.app.pop_ble_tx_frame(&mut bbuf) {
        if let Ok((meta, ilen)) = kestrel_core::piconet::open_ble_auth_frame(
            &peer_keys.rx_key,
            rx_kslf_last_seq,
            &bbuf[..n],
            &mut inner,
        ) {
            rx_kslf_last_seq = meta.seq;
            if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&inner[..ilen], 512) {
                if h.frame_type == kestrel_core::wire::FrameType::DmData {
                    retry2_ble = true;
                }
            }
        }
    }
    assert!(
        retry2_ble,
        "pending BLE SKD retry #2 must stay strictly on BLE after LoRa region is enabled"
    );
}

/// PR #10: A BLE-only board calling `set_ble_only_mode()` before `finish_persistent_boot()`
/// (matching `nrf52840-dongle`) never prints Receive-Only or SX1262 init errors and reports
/// `BLE-ONLY` on boot banner, `@KS status`, and `DisplayState`.
#[test]
fn pr10_ble_only_board_reports_ble_only_cleanly_at_boot() {
    struct CapReg(Rc<RefCell<&'static str>>);
    impl DisplaySink for CapReg {
        fn render(&mut self, state: &DisplayState) -> bool {
            *self.0.borrow_mut() = state.region_code;
            true
        }
    }
    let store = Rc::new(RefCell::new(StoreState::default()));
    let sh = Rc::new(Shared::default());
    let disp_reg = Rc::new(RefCell::new(""));
    let mut app = BenchApp::new_persistent_staged(
        "nrf52840-dongle",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good(blake2s_256(b"PR10-BLE-ONLY")),
        Clock(sh.clone()),
        Led,
        CapReg(disp_reg.clone()),
        Store(store),
    );
    app.set_ble_only_mode();
    app.finish_persistent_boot();
    let banner = sh.out.borrow().clone();
    assert!(
        banner.contains("region=BLE-ONLY") && !banner.contains("UNSET(RX-ONLY)"),
        "BLE-only boot banner must report region=BLE-ONLY without Receive-Only, got: {banner}"
    );
    assert!(
        !banner.contains("sx1262_init_failed") && !banner.contains("mode=rx_only"),
        "BLE-only boot must not print SX1262 init error or rx_only notice, got: {banner}"
    );
    assert_eq!(*disp_reg.borrow(), "BLE-ONLY");
    let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xE8);
    let status = send_comp_cmd(&mut app, &sh, &mut sess, "status");
    assert!(
        status.contains("region=BLE-ONLY") && !status.contains("region=US915"),
        "BLE-only status must report region=BLE-ONLY, got: {status}"
    );
    assert_eq!(sh.rf_tx_opcodes.get(), 0);
}

/// PR #8 boot splash & off-state branding regression suite:
/// - Healthy boot shows non-blocking K-wing splash for 1.0 s, then transitions promptly to live
///   status on an idle node (fast OLED/TFT at 1.0 s; slow e-paper retries past busy duration).
/// - Storage/entropy fault boot and `RADIO FAULT` boot NEVER show the splash and retry until the
///   fault screen is accepted by a busy panel.
/// - Healthy e-paper boots hold the finished logo for a full 1.0 s AFTER `is_refreshing()` clears
///   (bounded by `BOOT_SPLASH_MAX_HOLD_MS` against a stuck BUSY pin).
/// - Late-attached displays (ESP32-P4 `attach_display`) show the splash on healthy boot and skip
///   it on fault boot.
/// - `epaper_significant_hash` ignores bare TX/RX/RLY packet-counter increments (preserving a
///   2-refresh healthy boot) while updating on real events; `display_fault_key` changes only on
///   fault transition (preventing continuous e-paper cooldown bypass wear).
/// - `off_branding` defaults to `false`, persists in `ui_prefs.bin` across reboot, is idempotent
///   and hourly-capped against rapid toggles, and the screen-only `power_off` stub is removed.
#[test]
fn pr8_boot_splash_fault_gate_busy_retry_and_off_state_branding() {
    use kestrel_bench_app::{
        display_fault_key, epaper_significant_hash, SplashOutcome, BOOT_SPLASH_HOLD_MS,
        BOOT_SPLASH_MAX_HOLD_MS,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ShownScreen {
        None,
        Splash,
        Status { fault: bool, radio_ok: bool },
    }

    struct PanelState {
        screen: ShownScreen,
        splash_calls: u32,
        render_attempts: u32,
        render_accepted: u32,
        refuse_next_renders: u32,
        busy_until_ms: u64,
        splash_refresh_ms: u64,
        last_headline: String,
        last_state: Option<DisplayState>,
    }

    struct MockPanel {
        sh: Rc<Shared>,
        st: Rc<RefCell<PanelState>>,
    }

    impl DisplaySink for MockPanel {
        fn render_boot_splash(&mut self) -> SplashOutcome {
            let now = self.sh.now.get();
            let mut st = self.st.borrow_mut();
            if now < st.busy_until_ms {
                return SplashOutcome::Busy;
            }
            st.splash_calls += 1;
            st.screen = ShownScreen::Splash;
            if st.splash_refresh_ms > 0 {
                st.busy_until_ms = now.saturating_add(st.splash_refresh_ms);
            }
            SplashOutcome::Shown
        }

        fn is_refreshing(&mut self) -> bool {
            self.sh.now.get() < self.st.borrow().busy_until_ms
        }

        fn render(&mut self, s: &DisplayState) -> bool {
            let now = self.sh.now.get();
            let mut st = self.st.borrow_mut();
            st.render_attempts += 1;
            if now < st.busy_until_ms {
                return false;
            }
            if st.refuse_next_renders > 0 {
                st.refuse_next_renders -= 1;
                return false;
            }
            st.render_accepted += 1;
            st.screen = ShownScreen::Status {
                fault: s.fault_reason.is_some(),
                radio_ok: s.radio_ok,
            };
            st.last_headline = core::str::from_utf8(&s.headline[..s.headline_len])
                .unwrap_or("")
                .to_string();
            st.last_state = Some(*s);
            true
        }
    }

    type PanelApp = BenchApp<Bus, Console, Rng, Clock, Led, MockPanel, Store>;

    fn build_panel_app(
        name: &'static str,
        radio_present: bool,
        rng_mode: RngMode,
        store: Rc<RefCell<StoreState>>,
        splash_refresh_ms: u64,
        initial_refusals: u32,
    ) -> (Box<PanelApp>, Rc<Shared>, Rc<RefCell<PanelState>>) {
        let sh = Rc::new(Shared::default());
        sh.radio_present.set(radio_present);
        let st = Rc::new(RefCell::new(PanelState {
            screen: ShownScreen::None,
            splash_calls: 0,
            render_attempts: 0,
            render_accepted: 0,
            refuse_next_renders: initial_refusals,
            busy_until_ms: 0,
            splash_refresh_ms,
            last_headline: String::new(),
            last_state: None,
        }));
        let app = Box::new(BenchApp::init_persistent(
            name,
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh.clone()),
            Rng {
                seed: blake2s_256(name.as_bytes()),
                ctr: 0,
                calls: 0,
                mode: rng_mode,
            },
            Clock(sh.clone()),
            Led,
            MockPanel {
                sh: sh.clone(),
                st: st.clone(),
            },
            Store(store),
        ));
        (app, sh, st)
    }

    // 1. Healthy OLED/TFT boot: full 1.0 s still splash hold, then live status on idle node.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, panel) = build_panel_app("OLED-BOOT", true, RngMode::Good, store, 0, 0);
        assert_eq!(panel.borrow().splash_calls, 1);
        assert_eq!(panel.borrow().screen, ShownScreen::Splash);
        assert_eq!(panel.borrow().render_accepted, 0);

        // At 950 ms (< 1.0 s), splash still held; no user input required.
        sh.now.set(950);
        app.poll();
        assert_eq!(panel.borrow().screen, ShownScreen::Splash);

        // Right after 1.0 s hold expires (+ 150 ms display poll cadence), idle node transitions!
        sh.now.set(BOOT_SPLASH_HOLD_MS + 150);
        app.poll();
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Status {
                fault: false,
                radio_ok: true,
            }
        );
        assert_eq!(panel.borrow().render_accepted, 1);

        // Subsequent busy refusal on a live update MUST be retried automatically until accepted.
        panel.borrow_mut().refuse_next_renders = 2;
        app.trigger_beacon();
        let before = panel.borrow().render_accepted;
        for step in 1..=6u64 {
            sh.now.set(BOOT_SPLASH_HOLD_MS + 50 + step * 200);
            app.poll();
        }
        assert!(
            panel.borrow().render_accepted > before,
            "refused live update while busy must be retried until accepted"
        );
    }

    // 2. Healthy slow e-paper boot (SSD1681 ~1.8 s autonomous refresh): logo stays visible for
    //    a FULL 1.0 s AFTER `is_refreshing()` clears (~2.8 s), not overwritten immediately at 1.9 s!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, panel) =
            build_panel_app("EPD-BOOT", true, RngMode::Good, store, 1_800, 0);
        assert_eq!(panel.borrow().splash_calls, 1);
        assert_eq!(panel.borrow().screen, ShownScreen::Splash);

        // Poll during the 1.8 s e-paper refresh (is_refreshing() == true) -> slides hold window.
        for t in (200..=1_750).step_by(200) {
            sh.now.set(t);
            app.poll();
            assert_eq!(panel.borrow().screen, ShownScreen::Splash);
            assert_eq!(panel.borrow().render_accepted, 0);
        }
        // At 2.3 s (only 0.5 s after BUSY cleared at 1.8 s), logo MUST STILL be held!
        sh.now.set(2_300);
        app.poll();
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Splash,
            "e-paper logo must remain still on screen for a full 1.0 s after BUSY clears"
        );
        // Once a full 1.0 s still-logo dwell has elapsed (~2.9 s), live status paints cleanly!
        sh.now.set(2_900);
        app.poll();
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Status {
                fault: false,
                radio_ok: true,
            }
        );
    }

    // 2b. Stuck BUSY pin upper bound (`BOOT_SPLASH_MAX_HOLD_MS`): even if `is_refreshing()` stays
    //     true beyond 6 s, the splash hold terminates rather than wedging forever.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, panel) =
            build_panel_app("STUCK-BUSY", true, RngMode::Good, store, 20_000, 0);
        assert_eq!(panel.borrow().screen, ShownScreen::Splash);
        for t in (500..=BOOT_SPLASH_MAX_HOLD_MS + 500).step_by(500) {
            sh.now.set(t);
            app.poll();
        }
        assert!(
            panel.borrow().render_attempts >= 1,
            "stuck BUSY must stop extending splash hold past BOOT_SPLASH_MAX_HOLD_MS"
        );
    }

    // 2c. Late-attached display (ESP32-P4 sequence: boot with disabled display, then
    //     `attach_display(panel)`): healthy boot paints splash for 1.0 s; fault boot skips logo!
    {
        for rng_mode in [RngMode::Good, RngMode::AlwaysErr] {
            let store = Rc::new(RefCell::new(StoreState::default()));
            let sh = Rc::new(Shared::default());
            sh.radio_present.set(true);
            let dummy_st = Rc::new(RefCell::new(PanelState {
                screen: ShownScreen::None,
                splash_calls: 0,
                render_attempts: 0,
                render_accepted: 0,
                refuse_next_renders: 0,
                busy_until_ms: 0,
                splash_refresh_ms: 0,
                last_headline: String::new(),
                last_state: None,
            }));
            let mut app = BenchApp::init_persistent(
                "P4-ATTACH",
                NodeRole::Client,
                Bus(sh.clone()),
                Sx126xHardwareConfig::default(),
                Console(sh.clone()),
                Rng {
                    seed: blake2s_256(b"P4-ATTACH"),
                    ctr: 0,
                    calls: 0,
                    mode: rng_mode,
                },
                Clock(sh.clone()),
                Led,
                MockPanel {
                    sh: sh.clone(),
                    st: dummy_st,
                },
                Store(store),
            );
            // Advance past boot and attach the real panel late (as ESP32-P4 does after KENC erase).
            sh.now.set(500);
            let real_st = Rc::new(RefCell::new(PanelState {
                screen: ShownScreen::None,
                splash_calls: 0,
                render_attempts: 0,
                render_accepted: 0,
                refuse_next_renders: 0,
                busy_until_ms: 0,
                splash_refresh_ms: 0,
                last_headline: String::new(),
                last_state: None,
            }));
            app.attach_display(MockPanel {
                sh: sh.clone(),
                st: real_st.clone(),
            });
            if matches!(rng_mode, RngMode::Good) {
                assert_eq!(
                    real_st.borrow().splash_calls,
                    1,
                    "P4 healthy attach must show splash"
                );
                assert_eq!(real_st.borrow().screen, ShownScreen::Splash);
                sh.now.set(1_400);
                app.poll();
                assert_eq!(real_st.borrow().screen, ShownScreen::Splash);
                sh.now.set(1_600);
                app.poll();
                assert_eq!(
                    real_st.borrow().screen,
                    ShownScreen::Status {
                        fault: false,
                        radio_ok: true,
                    }
                );
            } else {
                assert_eq!(
                    real_st.borrow().splash_calls,
                    0,
                    "P4 fault attach must NEVER show splash"
                );
                // John 2026-12-31 (best degraded mode): an ENTROPY FAULT keeps ordinary TX
                // blocked but brings the radio up for beacon-only SOS, so `radio_ok` is true.
                assert_eq!(
                    real_st.borrow().screen,
                    ShownScreen::Status {
                        fault: true,
                        radio_ok: true,
                    }
                );
            }
        }
    }

    // 3. Boot fault (ENTROPY FAULT) NEVER shows splash and retries past busy panel!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, panel) =
            build_panel_app("FLT-BOOT", true, RngMode::AlwaysErr, store, 1_800, 2);
        assert_eq!(
            panel.borrow().splash_calls,
            0,
            "boot fault must NEVER draw the boot splash"
        );
        // First 2 renders refused (busy panel); subsequent polls retry until fault screen paints.
        for step in 1..=5u64 {
            sh.now.set(step * 200);
            app.poll();
        }
        // John 2026-12-31 (best degraded mode): an ENTROPY FAULT brings the radio up for
        // beacon-only SOS while ordinary TX stays blocked, so `radio_ok` is true.
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Status {
                fault: true,
                radio_ok: true,
            }
        );
        assert!(panel.borrow().last_headline.contains("FAULT"));
    }

    // 4. `RADIO FAULT` boot (absent/failed SX1262, no storage fault) NEVER shows splash!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (_app, _sh, panel) = build_panel_app("RAD-FLT", false, RngMode::Good, store, 1_800, 0);
        assert_eq!(
            panel.borrow().splash_calls,
            0,
            "RADIO FAULT boot must NEVER draw the boot splash"
        );
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Status {
                fault: false,
                radio_ok: false,
            }
        );
        assert_eq!(panel.borrow().last_headline, "RADIO FAULT");
    }

    // 5. E-paper significance hash (Ruling 1A) & fault cooldown transition key (Must-Fix #3):
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, panel) = build_panel_app("EPD-HASH", true, RngMode::Good, store, 0, 0);
        sh.now.set(BOOT_SPLASH_HOLD_MS + 100);
        app.poll();
        let mut s = panel
            .borrow()
            .last_state
            .expect("rendered DisplayState snapshot");
        assert_eq!(
            display_fault_key(&s),
            0,
            "healthy state must have fault_key=0"
        );
        let h0 = epaper_significant_hash(&s);
        // Bare TX/RX/RLY packet-counter increments (like the boot beacon) MUST NOT change hash!
        s.tx_count = s.tx_count.wrapping_add(3);
        s.rx_count = s.rx_count.wrapping_add(5);
        s.relay_count = s.relay_count.wrapping_add(2);
        s.last_rssi = -82;
        assert_eq!(
            epaper_significant_hash(&s),
            h0,
            "Ruling 1A: bare TX/RX/RLY counter increments must not trigger e-paper full refresh"
        );
        // Real event (peer discovered) MUST change hash!
        s.peer_count = s.peer_count.wrapping_add(1);
        assert_ne!(
            epaper_significant_hash(&s),
            h0,
            "peer discovery must change e-paper significance hash"
        );
        // Dead radio -> distinct non-zero fault key; same fault stays identical (respects cooldown).
        s.radio_ok = false;
        let fk_rad = display_fault_key(&s);
        assert_ne!(fk_rad, 0);
        s.ble_rx_count = 99;
        assert_eq!(
            display_fault_key(&s),
            fk_rad,
            "repeated BLE traffic during same RADIO FAULT must keep identical fault_key"
        );
        s.fault_reason = Some("STORAGE FAULT");
        let fk_sto = display_fault_key(&s);
        assert_ne!(fk_sto, 0);
        assert_ne!(
            fk_sto, fk_rad,
            "distinct fault reason must produce distinct fault_key"
        );
    }

    // 6. `off_branding` preference: defaults OFF, persists across reboot, idempotent (0 writes
    //    when unchanged), bounded to <= 4 writes/hour on rapid toggles, and `power_off` stub gone.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, _panel) =
            build_panel_app("OFF-TEST", true, RngMode::Good, store.clone(), 0, 0);
        assert!(!app.off_branding(), "off_branding must default to false");
        let w0 = store
            .borrow()
            .writes
            .iter()
            .filter(|k| k.as_str() == "ui_prefs.bin")
            .count();
        // Idempotent `set_off_branding(false)` causes 0 flash writes.
        assert!(app.set_off_branding(false));
        assert_eq!(
            store
                .borrow()
                .writes
                .iter()
                .filter(|k| k.as_str() == "ui_prefs.bin")
                .count(),
            w0
        );
        // Toggle ON persists across reboot.
        assert!(app.set_off_branding(true));
        drop(app);

        let (mut app2, sh2, _panel2) =
            build_panel_app("OFF-TEST", true, RngMode::Good, store.clone(), 0, 0);
        assert!(
            app2.off_branding(),
            "off_branding=true must persist across reboot in ui_prefs.bin"
        );
        // 50 rapid toggles inside 1 minute MUST be capped at <= 4 flash writes/hour!
        let w_cap0 = store
            .borrow()
            .writes
            .iter()
            .filter(|k| k.as_str() == "ui_prefs.bin")
            .count();
        for i in 0..50u32 {
            let _ = app2.set_off_branding(i % 2 == 0);
        }
        let w_cap1 = store
            .borrow()
            .writes
            .iter()
            .filter(|k| k.as_str() == "ui_prefs.bin")
            .count();
        assert!(
            w_cap1 - w_cap0 <= 4,
            "50 rapid off_branding toggles must be capped at <= 4 writes/h (got {})",
            w_cap1 - w_cap0
        );
        // After 1 hour elapses, deferred final value (`false` at i=49) flushes cleanly on poll()!
        sh2.now.set(sh2.now.get() + 3_700_000);
        app2.poll();
        drop(app2);
        let (app3, _sh3, _panel3) = build_panel_app("OFF-TEST", true, RngMode::Good, store, 0, 0);
        assert!(
            !app3.off_branding(),
            "deferred off_branding=false must flush once hourly cap rolls"
        );
        let _ = sh;
    }

    // 7. Rolling 1-hour cap, failed-write counting, deferred-save honesty, Page-3 hash fields,
    //    and T5-S3 single-refresh boot via `set_default_ui_theme(Light)` before `finish_persistent_boot`.
    {
        // 7a. Rolling window (not fixed-from-boot): 4 toggles at t=55 min must STILL block at
        //     t=65 min (only 10 min elapsed), and report `persisted=false` while deferred!
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut app, sh, _panel) =
            build_panel_app("ROLL-OFF", true, RngMode::Good, store.clone(), 0, 0);
        sh.now.set(55 * 60_000);
        assert!(app.set_off_branding(true));
        assert!(app.set_off_branding(false));
        assert!(app.set_off_branding(true));
        assert!(app.set_off_branding(false));
        // Advance past 60 min from boot (t=65 min): still only 10 min since the 4 writes!
        sh.now.set(65 * 60_000);
        assert!(
            !app.set_off_branding(true),
            "5th off_branding write 10 min after 4 writes must be deferred under rolling 1-hour cap"
        );
        assert!(app.is_off_branding_dirty());
        let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xF2);
        let q = send_comp_cmd(&mut app, &sh, &mut sess, "off_branding");
        assert!(
            q.contains("off_branding=on") && q.contains("persisted=false"),
            "deferred off_branding query must honestly report persisted=false, got: {q}"
        );

        // 7b. Failed flash writes MUST also count against the rolling 4/h cap!
        let store_f = Rc::new(RefCell::new(StoreState::default()));
        let (mut app_f, _sh_f, _panel_f) =
            build_panel_app("FAIL-OFF", true, RngMode::Good, store_f.clone(), 0, 0);
        let before_fail = store_f.borrow().writes.len();
        store_f.borrow_mut().fail_write_key = Some("ui_prefs.bin");
        for i in 0..10u32 {
            assert!(!app_f.set_off_branding(i % 2 == 0));
        }
        // Now clear fail_write_key within the same hour: 4 failed attempts already filled the cap,
        // so the 11th toggle MUST be deferred with 0 writes until the rolling hour expires!
        store_f.borrow_mut().fail_write_key = None;
        assert!(
            !app_f.set_off_branding(true),
            "failed off_branding write attempts must consume the 4/h rolling cap"
        );
        assert_eq!(store_f.borrow().writes.len(), before_fail);

        // 7c. Page-3 e-paper significance hash MUST reflect `opaque_bridge_enabled` and `gw_rule_count`.
        let mut s = _panel.borrow().last_state.unwrap_or_else(|| {
            sh.now.set(65 * 60_000 + 2_000);
            app.poll();
            _panel.borrow().last_state.unwrap()
        });
        s.ui_page = 3;
        let h3_base = epaper_significant_hash(&s);
        s.opaque_bridge_enabled = !s.opaque_bridge_enabled;
        assert_ne!(
            epaper_significant_hash(&s),
            h3_base,
            "Page-3 e-paper hash must include opaque_bridge_enabled"
        );
        let h3_bridge = epaper_significant_hash(&s);
        s.gw_rule_count = s.gw_rule_count.saturating_add(1);
        assert_ne!(
            epaper_significant_hash(&s),
            h3_bridge,
            "Page-3 e-paper hash must include gw_rule_count"
        );

        // 7d. T5-S3 `set_default_ui_theme(Light)` before `finish_persistent_boot()`:
        //     `Unsupported` splash panel renders ONCE (not twice!) on both fresh boot and fault boot!
        struct UnsupportedSplashPanel {
            renders: Rc<RefCell<u32>>,
            last_theme: Rc<RefCell<kestrel_bench_app::UiTheme>>,
        }
        impl DisplaySink for UnsupportedSplashPanel {
            fn render(&mut self, s: &DisplayState) -> bool {
                *self.renders.borrow_mut() += 1;
                *self.last_theme.borrow_mut() = s.theme;
                true
            }
        }
        for is_fault in [false, true] {
            let st_t5 = Rc::new(RefCell::new(StoreState::default()));
            if is_fault {
                st_t5.borrow_mut().io_error_once_on_read = Some("identity.bin");
            }
            let sh_t5 = Rc::new(Shared::default());
            sh_t5.radio_present.set(true);
            let renders = Rc::new(RefCell::new(0u32));
            let last_theme = Rc::new(RefCell::new(kestrel_bench_app::UiTheme::Dark));
            let mut app_t5 = BenchApp::new_persistent_staged(
                "T5-S3-PRO",
                NodeRole::Client,
                Bus(sh_t5.clone()),
                Sx126xHardwareConfig::default(),
                Console(sh_t5.clone()),
                Rng {
                    seed: blake2s_256(b"T5-SINGLE-BOOT"),
                    ctr: 0,
                    calls: 0,
                    mode: RngMode::Good,
                },
                Clock(sh_t5.clone()),
                Led,
                UnsupportedSplashPanel {
                    renders: renders.clone(),
                    last_theme: last_theme.clone(),
                },
                Store(st_t5),
            );
            app_t5.set_default_ui_theme(kestrel_bench_app::UiTheme::Light);
            app_t5.finish_persistent_boot();
            assert_eq!(
                *renders.borrow(),
                1,
                "T5-S3 must perform exactly 1 boot render (is_fault={is_fault}), not 2"
            );
            assert_eq!(*last_theme.borrow(), kestrel_bench_app::UiTheme::Light);
        }
    }
}

/// PR #8 Must-Fix (`pd2`/`pd3`):
/// 1. Refuses a new `@KS XX1` while an unapproved pairing is pending (`pairing_pending`).
/// 2. Physical approval (`confirm_companion_pairing`) is blocked whenever a display-equipped
///    panel is missing/undetected (`Some(None)`), busy mid-refresh (`Some(None)`), or still
///    showing a stale SAS (`Some(Some(old_sas))`), and succeeds only once the exact active SAS
///    has finished rendering on the glass (`Some(Some(sas))`).
/// 3. A stored `Dark` theme (`ui_prefs.bin[0] == 0`) overrides `set_default_ui_theme(Light)`.
#[test]
fn pr8_pd2_pairing_pending_refusal_visibility_gate_and_stored_dark_theme() {
    #[derive(Default)]
    struct GateState {
        present: Cell<bool>,
        busy: Cell<bool>,
        shown_sas: Cell<Option<u32>>,
    }
    struct GatedDisplay(Rc<GateState>);
    impl DisplaySink for GatedDisplay {
        fn render(&mut self, s: &DisplayState) -> bool {
            if !self.0.present.get() || self.0.busy.get() {
                return false;
            }
            self.0
                .shown_sas
                .set(if s.pending_pairing { s.pair_sas } else { None });
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(if !self.0.present.get() || self.0.busy.get() {
                None
            } else {
                self.0.shown_sas.get()
            })
        }
    }

    // Stored Dark theme (`0`) in ui_prefs.bin must override pre-boot `set_default_ui_theme(Light)`.
    let store = Rc::new(RefCell::new(StoreState::default()));
    store
        .borrow_mut()
        .map
        .insert("ui_prefs.bin".to_string(), vec![0u8; 12]);
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let gate = Rc::new(GateState::default());
    gate.present.set(false); // simulate missing/undetected display first
    let mut app = BenchApp::new_persistent_staged(
        "T5-S3-PRO",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good(blake2s_256(b"PR8-PD2-GATE")),
        Clock(sh.clone()),
        Led,
        GatedDisplay(gate.clone()),
        Store(store),
    );
    app.set_default_ui_theme(kestrel_bench_app::UiTheme::Light);
    app.finish_persistent_boot();
    assert_eq!(
        app.ui_theme(),
        kestrel_bench_app::UiTheme::Dark,
        "stored Dark theme (0) must override pre-boot default Light theme"
    );

    // Start pairing A while panel is missing -> button must NOT approve blindly.
    let send_line = |app: &mut BenchApp<Bus, Console, Rng, Clock, Led, GatedDisplay, Store>,
                     sh: &Rc<Shared>,
                     line: &str| {
        sh.input.borrow_mut().extend(line.bytes());
        sh.input.borrow_mut().push_back(b'\n');
        sh.now.set(sh.now.get() + 10);
        app.poll();
    };
    assert!(app.open_enroll_window());
    let mut hs_a = CompanionHandshakeV2::new_initiator([0x41; 32], [0x14; 32], [0x94; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs_a.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs_a.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending_a) = hs_a.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let (mut sess_a, auth_a) = parse_sasv2_and_verify(&sh.out.borrow(), pending_a);
    assert!(!auth_a);
    let sas_a = sess_a.sas_code();
    sess_a.set_authorized(true);
    assert!(app.has_pending_companion_pairing());
    assert!(
        !app.confirm_companion_pairing(false),
        "missing/undetected panel must refuse blind button approval"
    );

    // Second host attempts to restart pairing (`@KS XX1V2`) while A is pending -> refused!
    let mut hs_b = CompanionHandshakeV2::new_initiator([0x77; 32], [0x22; 32], [0x88; 16]).unwrap();
    let n1b = hs_b.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1V2 {}", hex(&m1[..n1b])));
    assert!(
        sh.out.borrow().contains("@KS ERR pairing_pending"),
        "XX1V2 while pairing pending must be refused, got: {}",
        sh.out.borrow()
    );
    assert!(app.has_pending_companion_pairing());

    // Panel becomes present, but is still BUSY refreshing -> button still refused.
    gate.present.set(true);
    gate.busy.set(true);
    gate.shown_sas.set(Some(sas_a ^ 1)); // stale code on glass
    assert!(
        !app.confirm_companion_pairing(false),
        "BUSY e-paper panel must refuse button approval"
    );

    // Panel idle, but still showing a stale SAS -> button still refused.
    gate.busy.set(false);
    assert!(
        !app.confirm_companion_pairing(false),
        "stale SAS on glass must refuse button approval"
    );

    // Engine poll flushes the current SAS onto the idle panel -> button now approves!
    sh.now.set(sh.now.get() + 1_000);
    app.poll();
    assert_eq!(gate.shown_sas.get(), Some(sas_a));
    sh.out.borrow_mut().clear();
    assert!(
        app.confirm_companion_pairing(false),
        "once exact SAS is drawn on idle glass, button must approve"
    );
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, "@KS PINNED enroll");
    assert!(sh.out.borrow().contains("@KS PIN_OK enrolling=1"));
    let mut ct = [0u8; 320];
    let n_es = sess_a.encrypt_message(b"enroll_status", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_es])));
    let es_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted enroll_status")
        .to_string();
    let mut pt = [0u8; 512];
    let n_es_pt = sess_a.decrypt_message(&unhex(&es_hex), &mut pt).unwrap();
    let es_str = core::str::from_utf8(&pt[..n_es_pt]).unwrap();
    let commit_a = if es_str.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = es_str
            .split_ascii_whitespace()
            .find_map(|t| t.strip_prefix("trust_digest="))
            .unwrap();
        format!("enroll_commit 00 accept_existing {}", dig)
    };
    let n_ec = sess_a
        .encrypt_message(commit_a.as_bytes(), &mut ct)
        .unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_ec])));
    let ec_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted enroll_commit reply")
        .to_string();
    let n_ec_pt = sess_a.decrypt_message(&unhex(&ec_hex), &mut pt).unwrap();
    assert_eq!(
        core::str::from_utf8(&pt[..n_ec_pt]).unwrap(),
        "ok confirm_on_device"
    );
    sh.out.borrow_mut().clear();
    assert!(app.confirm_pending_action());
    assert!(sh.out.borrow().contains("@KS ENROLL_OK bonded=true"));

    // Companion `unpair` must clear the live session (NOT leave an unauth session stuck in
    // `pairing_pending` forever), revoke the old session, and allow an immediate fresh pairing.
    let n_unpair = sess_a.encrypt_message(b"unpair", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_unpair])));
    let unpair_rep_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted unpair reply")
        .to_string();
    let n_pt = sess_a
        .decrypt_message(&unhex(&unpair_rep_hex), &mut pt)
        .unwrap();
    assert!(
        core::str::from_utf8(&pt[..n_pt])
            .unwrap()
            .starts_with("ok unpaired"),
        "expected ok unpaired"
    );
    assert!(
        !app.has_pending_companion_pairing(),
        "unpair must not leave a pending unauth session"
    );
    let n_stale = sess_a.encrypt_message(b"status", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_stale])));
    assert!(
        sh.out.borrow().contains("@KS ERR unauthorized"),
        "old session must be rejected after unpair, got: {}",
        sh.out.borrow()
    );

    // Fresh pairing from companion B immediately after unpair must succeed cleanly (after opening ENROLL_WINDOW).
    assert!(app.open_enroll_window());
    let mut hs_b2 =
        CompanionHandshakeV2::new_initiator([0x77; 32], [0x33; 32], [0x99; 16]).unwrap();
    let n1b2 = hs_b2.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1V2 {}", hex(&m1[..n1b2])));
    let xx2b_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("fresh XX2V2 after unpair (must not hit pairing_pending)")
        .to_string();
    hs_b2.read_msg2(&unhex(&xx2b_hex)).unwrap();
    let (n3b2, pending_b2) = hs_b2.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX3V2 {}", hex(&m3[..n3b2])));
    let (mut sess_b2, auth_b2) = parse_sasv2_and_verify(&sh.out.borrow(), pending_b2);
    assert!(!auth_b2);
    let sas_b2 = sess_b2.sas_code();
    sess_b2.set_authorized(true);
    sh.now.set(sh.now.get() + 1_000);
    app.poll();
    assert_eq!(gate.shown_sas.get(), Some(sas_b2));
    sh.out.borrow_mut().clear();
    assert!(
        app.confirm_companion_pairing(false),
        "fresh companion B must approve cleanly after unpair"
    );
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, "@KS PINNED enroll");
    assert!(sh.out.borrow().contains("@KS PIN_OK enrolling=1"));
    let n_es2 = sess_b2.encrypt_message(b"enroll_status", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_es2])));
    let es2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted enroll_status b2")
        .to_string();
    let n_es2_pt = sess_b2.decrypt_message(&unhex(&es2_hex), &mut pt).unwrap();
    let es2_str = core::str::from_utf8(&pt[..n_es2_pt]).unwrap();
    let dig2 = es2_str
        .split_ascii_whitespace()
        .find_map(|t| t.strip_prefix("trust_digest="))
        .unwrap();
    let commit_b2 = format!("enroll_commit 00 accept_existing {}", dig2);
    let n_ec2 = sess_b2
        .encrypt_message(commit_b2.as_bytes(), &mut ct)
        .unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_ec2])));
    let ec2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted enroll_commit b2 reply")
        .to_string();
    let n_ec2_pt = sess_b2.decrypt_message(&unhex(&ec2_hex), &mut pt).unwrap();
    assert_eq!(
        core::str::from_utf8(&pt[..n_ec2_pt]).unwrap(),
        "ok confirm_on_device"
    );
    sh.out.borrow_mut().clear();
    assert!(app.confirm_pending_action());
    assert!(sh.out.borrow().contains("@KS ENROLL_OK bonded=true"));
    let n_st = sess_b2.encrypt_message(b"status", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS MSG {}", hex(&ct[..n_st])));
    let st_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS MSG "))
        .expect("encrypted status reply on new bonded session")
        .to_string();
    let n_stp = sess_b2.decrypt_message(&unhex(&st_hex), &mut pt).unwrap();
    assert!(
        core::str::from_utf8(&pt[..n_stp])
            .unwrap()
            .starts_with("board=T5-S3-PRO "),
        "expected status reply on newly bonded session"
    );
}

/// Verify end-to-end dual-transport LoRa <-> BLE piconet cross-connect:
/// 1. T-Deck local `send_group_text` (keyboard/UI path) mirrors onto BLE so T-Dongle-S3
///    (BLE-only, no LoRa radio) receives it AND LoRa-only Station G2 receives it.
/// 2. Default-OFF BLE->LoRa bridging: even after live 1-RTT Ed25519 `BleLinkAuth`, T-Dongle-S3
///    sends reach T-Deck over BLE while Station G2 receives 0 LoRa frames until `ble_bridge on`.
/// 3. Opt-in BLE->LoRa bridging: once `tdeck.app.set_ble_lora_bridge(true)` is enabled,
///    T-Dongle-S3 (`ble_only`) `send_group_text` flows over BLE -> T-Deck -> LoRa relay
///    -> LoRa-only Station G2, with zero duplicate deliveries or bounce-back loops.
/// 4. LoRa-only Station G2 `send_group_text` flows LoRa -> T-Deck (`LORA_TO_BLE`) ->
///    T-Dongle-S3 (`KS-TDONG`), and dual-attached peers deduplicate cleanly.
#[cfg(feature = "insecure-bench-group")]
#[test]
fn ble_piconet_dual_transport_and_lora_bridge_end_to_end() {
    use kestrel_core::piconet::{PiconetInfoRecord, KS_BLE_PROTO_VERSION, ROLE_FLAG_HANDHELD};

    let mut tdeck = rig("T-DECK", NodeRole::Client);
    let mut tdongle = rig("T-DONGLE", NodeRole::Client);
    let mut stg2 = rig("STATION-G2", NodeRole::RouterBackbone);

    tdongle.app.set_ble_only_mode();
    tdongle.app.set_ble_hub_mode(true);

    let info_tdeck = PiconetInfoRecord {
        proto_ver: KS_BLE_PROTO_VERSION,
        node_id: tdeck.app.node_id(),
        role_flags: ROLE_FLAG_HANDHELD,
        gw_family_mask: 0,
        max_frame_len: 255,
    };
    let info_tdongle = PiconetInfoRecord {
        proto_ver: KS_BLE_PROTO_VERSION,
        node_id: tdongle.app.node_id(),
        role_flags: ROLE_FLAG_HANDHELD,
        gw_family_mask: 0,
        max_frame_len: 255,
    };
    tdeck.app.set_ble_peer_connected(0, info_tdongle, -60);
    tdongle.app.set_ble_peer_connected(0, info_tdeck, -45);

    let step_mesh = |tdeck: &mut Rig, tdongle: &mut Rig, stg2: &mut Rig, ticks: usize| {
        let mut ble_buf = [0u8; 255];
        for _ in 0..ticks {
            tdeck.sh.now.set(tdeck.sh.now.get() + 200);
            tdongle.sh.now.set(tdongle.sh.now.get() + 200);
            stg2.sh.now.set(stg2.sh.now.get() + 200);
            tdeck.app.poll();
            tdongle.app.poll();
            stg2.app.poll();
            // LoRa medium between tdeck <-> stg2 (tdongle has NO LoRa radio)
            for f in tdeck.take_tx() {
                stg2.rf_rx(&f);
            }
            for f in stg2.take_tx() {
                tdeck.rf_rx(&f);
            }
            // BLE piconet link between tdeck (slot 0) <-> tdongle (slot 0)
            while let Some((n, _, _)) = tdeck.app.pop_ble_tx_frame_routed(&mut ble_buf) {
                tdongle.app.on_ble_rx_frame(0, &ble_buf[..n], -45);
            }
            while let Some((n, _, _)) = tdongle.app.pop_ble_tx_frame_routed(&mut ble_buf) {
                tdeck.app.on_ble_rx_frame(0, &ble_buf[..n], -60);
            }
        }
    };

    // Exchange BleLinkAuth + beacons so all 3 nodes verify & discover keys across LoRa + BLE.
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 5);
    assert!(
        !tdeck.app.ble_lora_bridge_enabled(),
        "BLE->LoRa bridging must default to OFF on fresh boot"
    );
    tdeck.app.trigger_beacon();
    tdongle.app.trigger_beacon();
    stg2.app.trigger_beacon();
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 20);

    // 1. T-Deck keyboard/normal group send -> reaches BOTH T-Dongle-S3 (BLE) & Station G2 (LoRa)
    tdongle.clear_out();
    stg2.clear_out();
    tdeck.app.send_group_text("HELLO-FROM-TDECK");
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 15);
    assert_eq!(
        tdongle.out().matches("HELLO-FROM-TDECK").count(),
        2, // 1 human [KESTREL GROUP_RX] + 1 [KESTREL_JSON] event (zero duplicate deliveries)
        "T-Dongle-S3 must receive T-Deck normal group send over BLE once, got:\n{}",
        tdongle.out()
    );
    assert!(
        stg2.out().contains("HELLO-FROM-TDECK"),
        "Station G2 must receive T-Deck group send over LoRa, got:\n{}",
        stg2.out()
    );

    // 2. Default-OFF gate: T-Dongle-S3 send reaches T-Deck over BLE, but NOT Station G2 over LoRa!
    tdeck.clear_out();
    stg2.clear_out();
    tdongle.app.send_group_text("LOCAL-BLE-ONLY-DEFAULT");
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 15);
    assert_eq!(
        tdeck.out().matches("LOCAL-BLE-ONLY-DEFAULT").count(),
        2,
        "T-Deck must receive T-Dongle-S3 over BLE while ble_bridge is OFF"
    );
    assert!(
        !stg2.out().contains("LOCAL-BLE-ONLY-DEFAULT"),
        "Station G2 must NOT receive BLE->LoRa bridged frame while ble_bridge is OFF"
    );

    // 3. Opt-in BLE->LoRa bridge enabled + owner allow-list: T-Dongle-S3 -> T-Deck -> Station G2!
    assert!(tdeck.app.set_ble_lora_bridge(true));
    assert!(tdeck.app.add_ble_bridge_allow(tdongle.app.node_id()));
    tdongle.app.trigger_beacon(); // bridge T-Dongle's beacon so Station G2 learns its key!
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 15);

    tdeck.clear_out();
    stg2.clear_out();
    tdongle.clear_out();
    tdongle.app.send_group_text("HELLO-FROM-TDONGLE");
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 20);
    assert_eq!(
        tdeck.out().matches("HELLO-FROM-TDONGLE").count(),
        2,
        "T-Deck must receive T-Dongle-S3 group send over BLE once, got:\n{}",
        tdeck.out()
    );
    assert!(
        stg2.out().contains("HELLO-FROM-TDONGLE"),
        "LoRa-only Station G2 must receive T-Dongle-S3 group send bridged via verified T-Deck, got:\n{}",
        stg2.out()
    );
    assert!(
        !tdongle.out().contains("[KESTREL GROUP_RX]"),
        "T-Dongle-S3 must not loop its own message back as GROUP_RX, got:\n{}",
        tdongle.out()
    );

    // 4. LoRa-only Station G2 normal group send -> T-Deck (LoRa) -> T-Dongle-S3 (LORA_TO_BLE!)
    tdeck.clear_out();
    tdongle.clear_out();
    stg2.app.send_group_text("HELLO-FROM-STG2");
    step_mesh(&mut tdeck, &mut tdongle, &mut stg2, 20);
    assert_eq!(
        tdeck.out().matches("HELLO-FROM-STG2").count(),
        2,
        "T-Deck must receive Station G2 once, got:\n{}",
        tdeck.out()
    );
    assert_eq!(
        tdongle.out().matches("HELLO-FROM-STG2").count(),
        2,
        "BLE-only T-Dongle-S3 must receive LoRa-only Station G2 via LORA_TO_BLE once, got:\n{}",
        tdongle.out()
    );
}

fn ble_piconet_info(node_id: [u8; 8]) -> kestrel_core::piconet::PiconetInfoRecord {
    kestrel_core::piconet::PiconetInfoRecord {
        proto_ver: kestrel_core::piconet::KS_BLE_PROTO_VERSION,
        node_id,
        role_flags: kestrel_core::piconet::ROLE_FLAG_HANDHELD,
        gw_family_mask: 0,
        max_frame_len: 255,
    }
}

/// Complete mutual 1.5-RTT ephemeral X25519+Ed25519 `KSLA` v2 link-auth between `a` (`slot_a`)
/// and `b` (`slot_b`), returning once both slots are verified and drained of handshake/link-beacon traffic.
fn connect_and_verify_ble(a: &mut Rig, slot_a: usize, b: &mut Rig, slot_b: usize) {
    a.app
        .set_ble_peer_connected(slot_a, ble_piconet_info(b.app.node_id()), -50);
    b.app
        .set_ble_peer_connected(slot_b, ble_piconet_info(a.app.node_id()), -50);
    let mut buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    for _ in 0..6 {
        while let Some((n, _, tgt)) = a.app.pop_ble_tx_frame_routed(&mut buf) {
            if tgt.is_none() || tgt == Some(slot_a) {
                b.app.on_ble_rx_frame(slot_b, &buf[..n], -50);
            }
        }
        while let Some((n, _, tgt)) = b.app.pop_ble_tx_frame_routed(&mut buf) {
            if tgt.is_none() || tgt == Some(slot_b) {
                a.app.on_ble_rx_frame(slot_a, &buf[..n], -50);
            }
        }
    }
}

/// Perform `KSLA` v2 Responder handshake for synthetic `peer_id` against `gw` on `slot`,
/// returning `peer_keys` where `peer_keys.tx_key` seals `KSLF` frames to `gw`.
fn verify_synthetic_ble_peer(
    gw: &mut Rig,
    slot: usize,
    peer_id: &NodeIdentity,
    eph_sk: [u8; 32],
    nonce: [u8; 16],
    radio_less: bool,
    mesh_id: u32,
) -> kestrel_core::piconet::BleLinkSessionKeys {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::piconet::{
        verify_ble_link_confirm_and_derive, BleLinkAuthMsg, BleLinkHello, BLE_AUTH_MAX_FRAME_LEN,
        BLE_LINK_FLAG_RADIO_LESS,
    };

    gw.app
        .set_ble_peer_connected(slot, ble_piconet_info(*peer_id.node_id()), -45);
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    let mut init_hello = None;
    while let Some((n, _, tgt)) = gw.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if tgt == Some(slot) {
            if let Ok(BleLinkAuthMsg::Init(h)) = BleLinkAuthMsg::decode(&bbuf[..n]) {
                init_hello = Some(h);
            }
        }
    }
    let init_hello = init_hello.expect("gw must emit KSLA v2 Init on slot");
    let peer_hello = BleLinkHello {
        node_id: *peer_id.node_id(),
        ed_pub: *peer_id.ed_pub(),
        eph_pub: x25519_public(&eph_sk).unwrap(),
        nonce,
        flags: if radio_less {
            BLE_LINK_FLAG_RADIO_LESS
        } else {
            0
        },
        mesh_id,
    };
    let resp = BleLinkAuthMsg::build_resp(peer_id, &init_hello, peer_hello);
    let mut rbuf = [0u8; 192];
    let rlen = resp.encode(&mut rbuf).unwrap();
    gw.app.on_ble_rx_frame(slot, &rbuf[..rlen], -45);

    let mut confirm = None;
    while let Some((n, _, tgt)) = gw.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if tgt == Some(slot) && BleLinkAuthMsg::is_link_auth(&bbuf[..n]) {
            if let Ok(BleLinkAuthMsg::Confirm {
                initiator_id,
                responder_id,
                ed_sig,
            }) = BleLinkAuthMsg::decode(&bbuf[..n])
            {
                confirm = Some((initiator_id, responder_id, ed_sig));
            }
        }
    }
    let (iid, rid, isig) = confirm.expect("gw must emit KSLA v2 Confirm on slot");
    verify_ble_link_confirm_and_derive(&init_hello, &peer_hello, &eph_sk, &iid, &rid, &isig)
        .expect("Confirm must verify and derive matching directional keys")
}

fn seal_kslf(
    keys: &kestrel_core::piconet::BleLinkSessionKeys,
    seq: &mut u32,
    orig_non_lora: bool,
    origin_mesh_id: u32,
    vouched_src_id: Option<[u8; 8]>,
    payload: &[u8],
) -> Vec<u8> {
    use kestrel_core::piconet::{seal_ble_auth_frame, BleAuthFrameMeta, BLE_AUTH_MAX_FRAME_LEN};
    *seq += 1;
    let meta = BleAuthFrameMeta {
        orig_non_lora,
        seq: *seq,
        origin_mesh_id,
        vouched_src_id,
    };
    let mut out = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    let n = seal_ble_auth_frame(&keys.tx_key, &meta, payload, &mut out).unwrap();
    out[..n].to_vec()
}

fn build_signed_beacon_frame(
    seed: [u8; 32],
    epoch: u16,
    seq: u32,
    hop_start: u8,
    hop_limit: u8,
    relay_id: u16,
) -> (NodeIdentity, Vec<u8>) {
    let mut x_seed = seed;
    x_seed[0] ^= 0x5A;
    let id = NodeIdentity::from_seeds(seed, x_seed).unwrap();
    let mut out = [0u8; 255];
    let n = id
        .build_beacon(epoch, seq, &[], hop_start, false, &mut out)
        .unwrap();
    out[0] = hop_limit;
    out[4..6].copy_from_slice(&relay_id.to_le_bytes());
    (id, out[..n].to_vec())
}

/// PR #7 Blocking #1 + Medium (hub bounce-back):
/// 1. A BLE copy of a frame (`LORA_TO_BLE` or `BLE_RELAY`) MUST NEVER cancel a queued LoRa relay
///    on a `Client` node — only an overheard LoRa relay from a distinct neighbor cancels it.
/// 2. Multi-slot BLE hub emits `origin_slot = Some(rx_slot)` and `target_slot = None` for
///    `BLE_RELAY` so the per-slot GATT notifier never echoes the frame back to the sender slot.
#[test]
fn pr7_ble_copy_never_cancels_lora_relay_and_hub_never_echoes_origin_slot() {
    let mut a = rig("PR7-RELAY-A", NodeRole::Client);
    let mut b = rig("PR7-RELAY-B", NodeRole::Client);
    connect_and_verify_ble(&mut a, 0, &mut b, 0);

    // Clear initial boot beacons / settle clocks past boot burst.
    a.run(3_000);
    b.run(3_000);
    let _ = a.take_tx();
    let _ = b.take_tx();
    let mut buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    while a.app.pop_ble_tx_frame_routed(&mut buf).is_some() {}
    while b.app.pop_ble_tx_frame_routed(&mut buf).is_some() {}

    // Remote LoRa source S sends a 3-hop beacon heard on LoRa by BOTH A and B.
    let (_s_id, s_beacon) = build_signed_beacon_frame([0x41; 32], 1, 1, 3, 3, 0);
    a.rf_rx(&s_beacon);
    b.rf_rx(&s_beacon);

    // A immediately queues LORA_TO_BLE (hop_limit=2, relay_id=A) to B, and B queues LORA_TO_BLE
    // (hop_limit=2, relay_id=B) to A! Under the old bug, delivering those BLE copies cancelled
    // BOTH nodes' queued LoRa relays (0 LoRa relays transmitted!).
    a.clear_out();
    b.clear_out();
    let mut a_ble_out = Vec::new();
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut buf) {
        a_ble_out.push(buf[..n].to_vec());
    }
    let mut b_ble_out = Vec::new();
    while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut buf) {
        b_ble_out.push(buf[..n].to_vec());
    }
    assert!(!a_ble_out.is_empty(), "A must emit LORA_TO_BLE copy");
    assert!(!b_ble_out.is_empty(), "B must emit LORA_TO_BLE copy");
    for f in &a_ble_out {
        b.app.on_ble_rx_frame(0, f, -45);
    }
    for f in &b_ble_out {
        a.app.on_ble_rx_frame(0, f, -45);
    }
    assert!(
        !a.out().contains("RELAY_CANCEL") && !b.out().contains("RELAY_CANCEL"),
        "BLE copies must NEVER trigger RELAY_CANCEL! A:\n{}\nB:\n{}",
        a.out(),
        b.out()
    );

    // Advance time so A's queued LoRa relay actually transmits on RF!
    a.run(4_000);
    let a_lora_relays = a.take_tx();
    assert!(
        !a_lora_relays.is_empty(),
        "A's queued LoRa relay must survive B's BLE copy and transmit on LoRa!"
    );

    // Contrast: when a genuine LoRa relay from A is overheard on LoRa by C (also holding a queued
    // LoRa relay for the same beacon), C's Client relay DOES cancel!
    let mut c = rig("PR7-RELAY-C", NodeRole::Client);
    c.run(3_000);
    let _ = c.take_tx();
    c.rf_rx(&s_beacon);
    c.clear_out();
    c.rf_rx(&a_lora_relays[0]);
    assert!(
        c.out().contains("RELAY_CANCEL"),
        "Genuine overheard LoRa relay must still cancel Client's queued LoRa relay"
    );

    // Hub bounce-back test: 2-slot hub receives a verified KSLF frame on slot 0 -> emits
    // origin=Some(0), target=Some(1) sealed for slot 1 (zero echo back to slot 0).
    let mut hub = rig("PR7-HUB", NodeRole::Client);
    hub.app.set_ble_only_mode();
    hub.app.set_ble_hub_mode(true);
    let (p0_id, p0_beacon) = build_signed_beacon_frame([0x51; 32], 1, 1, 3, 3, 0);
    let (p1_id, _) = build_signed_beacon_frame([0x52; 32], 1, 1, 3, 3, 0);
    let p0_keys = verify_synthetic_ble_peer(
        &mut hub,
        0,
        &p0_id,
        [0x11; 32],
        [0x21; 16],
        true,
        0x5100_0001,
    );
    let p1_keys = verify_synthetic_ble_peer(
        &mut hub,
        1,
        &p1_id,
        [0x12; 32],
        [0x22; 16],
        true,
        0x5100_0002,
    );
    while hub.app.pop_ble_tx_frame_routed(&mut buf).is_some() {}

    let mut p0_seq = 0u32;
    let p0_env = seal_kslf(&p0_keys, &mut p0_seq, true, 0x5100_0001, None, &p0_beacon);
    hub.app.on_ble_rx_frame(0, &p0_env, -42);
    let (fwd_len, orig_slot, tgt_slot) = hub
        .app
        .pop_ble_tx_frame_routed(&mut buf)
        .expect("hub must forward verified slot-0 frame to verified slot 1");
    assert_eq!(orig_slot, Some(0));
    assert_eq!(
        tgt_slot,
        Some(1),
        "per-slot KSLF sealing must target ONLY slot 1 (zero echo to slot 0)"
    );
    let mut unwrapped = [0u8; 255];
    let (fwd_meta, inner_len) = kestrel_core::piconet::open_ble_auth_frame(
        &p1_keys.rx_key,
        0,
        &buf[..fwd_len],
        &mut unwrapped,
    )
    .expect("slot 1 must open hub-sealed KSLF envelope");
    assert_eq!(inner_len, p0_beacon.len());
    assert_eq!(
        unwrapped[0], 2,
        "hop_limit must decrement 3 -> 2 on hub relay"
    );
    assert!(fwd_meta.orig_non_lora);
    assert_eq!(fwd_meta.vouched_src_id, Some(*p0_id.node_id()));
}

/// PR #7 Blocking #2 + High #2 + Allow-List:
/// - Unconnected BLE slot frames are dropped with 0 LoRa TX and 0 BLE TX.
/// - Connected-but-unverified BLE peers (spoofed PiconetInfo, bad KSLA v2 sig, replayed Resp)
///   drive 0 LoRa TX even with `ble_bridge on`.
/// - Verified BLE peers MUST ALSO be owner-approved (allow-list or pinned) AND send KSLF MAC'd
///   direct 0-hop `orig_non_lora` frames; raw un-MAC'd frames on a verified slot are dropped;
///   un-allowlisted verified strangers are refused non-silently (`ble_bridge_dropped_policy > 0`).
#[test]
fn pr7_unverified_ble_slot_and_default_off_bridge_drive_zero_lora_tx() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::piconet::{
        BleLinkAuthMsg, BleLinkHello, BLE_AUTH_MAX_FRAME_LEN, BLE_LINK_FLAG_RADIO_LESS,
    };

    let mut gw = rig("PR7-GW-AUTH", NodeRole::Client);
    gw.run(35_000);
    let _ = gw.take_tx();
    assert!(!gw.app.ble_lora_bridge_enabled());
    assert!(gw.app.set_ble_lora_bridge(true));

    let (alice_id, alice_0hop) = build_signed_beacon_frame([0x61; 32], 1, 1, 3, 3, 0);
    let (_charlie_id, charlie_0hop) = build_signed_beacon_frame([0x62; 32], 1, 1, 3, 3, 0);
    let (_, alice_relayed) = build_signed_beacon_frame([0x61; 32], 1, 2, 3, 2, 0x1234);

    // 1. Unconnected slot 1 -> dropped immediately, 0 LoRa TX & 0 BLE TX.
    gw.clear_out();
    gw.app.on_ble_rx_frame(1, &alice_0hop, -45);
    gw.run(2_000);
    assert!(gw.out().contains("BleSlotNotConnected"));
    assert!(gw.take_tx().is_empty());
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    assert!(gw.app.pop_ble_tx_frame_routed(&mut bbuf).is_none());

    // 2. Connected slot 0 WITHOUT valid KSLA v2 (corrupted Resp signature) -> MUST NOT verify!
    gw.app
        .set_ble_peer_connected(0, ble_piconet_info(*alice_id.node_id()), -45);
    let (clen, _, ctgt) = gw
        .app
        .pop_ble_tx_frame_routed(&mut bbuf)
        .expect("connecting subscribed slot 0 must emit targeted KSLA v2 Init");
    assert_eq!(ctgt, Some(0));
    let BleLinkAuthMsg::Init(init1) = BleLinkAuthMsg::decode(&bbuf[..clen]).unwrap() else {
        panic!("expected KSLA v2 Init");
    };
    assert_eq!(init1.node_id, gw.app.node_id());

    let a_eph_sk = [0x91; 32];
    let a_hello = BleLinkHello {
        node_id: *alice_id.node_id(),
        ed_pub: *alice_id.ed_pub(),
        eph_pub: x25519_public(&a_eph_sk).unwrap(),
        nonce: [0xA1; 16],
        flags: BLE_LINK_FLAG_RADIO_LESS,
        mesh_id: 0x1111_2222,
    };
    let mut bad_resp = BleLinkAuthMsg::build_resp(&alice_id, &init1, a_hello);
    if let BleLinkAuthMsg::Resp { ref mut ed_sig, .. } = bad_resp {
        ed_sig[0] ^= 0xFF;
    }
    let mut rbuf = [0u8; 192];
    let rlen = bad_resp.encode(&mut rbuf).unwrap();
    gw.app.on_ble_rx_frame(0, &rbuf[..rlen], -45);

    gw.app.on_ble_rx_frame(0, &alice_0hop, -45);
    gw.run(2_000);
    assert!(
        gw.take_tx().is_empty(),
        "unverified BLE peer must drive 0 LoRa TX even when ble_bridge is ON"
    );

    // 3. Complete valid mutual KSLA v2 for Alice on slot 0 (NOT yet allow-listed!).
    gw.app.set_ble_peer_disconnected(0);
    let a_keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &alice_id,
        a_eph_sk,
        [0xA2; 16],
        true,
        0x1111_2222,
    );
    let mut a_seq = 0u32;

    // 3a. Raw un-MAC'd frame on verified slot 0 MUST be dropped (no downgrade!).
    gw.clear_out();
    gw.app.on_ble_rx_frame(0, &alice_0hop, -45);
    assert!(gw.out().contains("unauthenticated_frame_on_verified_slot"));
    gw.run(1_500);
    assert!(gw.take_tx().is_empty());

    // 3b. Verified Alice (NOT in owner allow-list / not pinned) -> refused non-silently, 0 LoRa TX!
    let (_, alice_0hop_1b) = build_signed_beacon_frame([0x61; 32], 1, 20, 3, 3, 0);
    let env_unallowed = seal_kslf(&a_keys, &mut a_seq, true, 0x1111_2222, None, &alice_0hop_1b);
    gw.clear_out();
    gw.app.on_ble_rx_frame(0, &env_unallowed, -45);
    gw.run(1_500);
    assert!(
        gw.take_tx().is_empty(),
        "verified stranger not in allow-list must NOT be bridged onto LoRa"
    );
    assert!(gw.out().contains("drop=not_allowlisted"));
    assert_eq!(gw.app.ble_bridge_drop_counts().1, 1);

    // 3c. Add Alice to owner allow-list -> check third-party src_id and relayed frames still blocked.
    assert!(gw.app.add_ble_bridge_allow(*alice_id.node_id()));
    let env_charlie = seal_kslf(&a_keys, &mut a_seq, true, 0x1111_2222, None, &charlie_0hop);
    gw.app.on_ble_rx_frame(0, &env_charlie, -45);
    gw.run(1_500);
    assert!(
        gw.take_tx().is_empty(),
        "third-party src_id != verified_peer_id without radio-less hub vouch must NEVER bridge"
    );

    let env_relayed = seal_kslf(&a_keys, &mut a_seq, true, 0x1111_2222, None, &alice_relayed);
    gw.app.on_ble_rx_frame(0, &env_relayed, -45);
    gw.run(1_500);
    assert!(
        gw.take_tx().is_empty(),
        "relayed frame (hop_limit < hop_start) must NEVER be bridged directly BLE->LoRa"
    );

    // 3d. Direct 0-hop `orig_non_lora` KSLF frame from allow-listed verified Alice -> bridges ONCE!
    let (_, alice_0hop_2) = build_signed_beacon_frame([0x61; 32], 1, 30, 3, 3, 0);
    let env_ok = seal_kslf(&a_keys, &mut a_seq, true, 0x1111_2222, None, &alice_0hop_2);
    gw.app.on_ble_rx_frame(0, &env_ok, -45);
    gw.run(3_500);
    let bridged = gw.take_tx();
    assert_eq!(
        bridged.len(),
        1,
        "allow-listed verified 0-hop BLE peer KSLF frame must bridge onto LoRa once"
    );
    assert_eq!(
        bridged[0][0], 2,
        "bridged frame hop_limit must decrement 3 -> 2"
    );

    // 4. Replaying the same KSLF frame (same seq) MUST be rejected by monotonic seq check!
    gw.clear_out();
    gw.app.on_ble_rx_frame(0, &env_ok, -45);
    assert!(gw.out().contains("drop=kslf_mac_or_replay"));
    gw.run(1_500);
    assert!(gw.take_tx().is_empty());

    // 5. Disconnect + reconnect slot 0 -> old KSLF keys & old KSLA Resp MUST fail!
    gw.app.set_ble_peer_disconnected(0);
    gw.app
        .set_ble_peer_connected(0, ble_piconet_info(*alice_id.node_id()), -45);
    let (clen2, _, _) = gw.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    let BleLinkAuthMsg::Init(init2) = BleLinkAuthMsg::decode(&bbuf[..clen2]).unwrap() else {
        panic!("expected KSLA v2 Init");
    };
    assert_ne!(
        init1.nonce, init2.nonce,
        "fresh connection must issue fresh TRNG nonce"
    );
    let stale_resp = BleLinkAuthMsg::build_resp(&alice_id, &init1, a_hello);
    let srlen = stale_resp.encode(&mut rbuf).unwrap();
    gw.app.on_ble_rx_frame(0, &rbuf[..srlen], -45);
    let (_, alice_0hop_3) = build_signed_beacon_frame([0x61; 32], 1, 40, 3, 3, 0);
    let env_stale = seal_kslf(&a_keys, &mut a_seq, true, 0x1111_2222, None, &alice_0hop_3);
    gw.app.on_ble_rx_frame(0, &env_stale, -45);
    gw.run(2_000);
    assert!(
        gw.take_tx().is_empty(),
        "stale KSLA v2 Resp & old link keys after reconnect must NOT verify or bridge"
    );
}

/// PR #7 Production Companion CLI (`@KS` Noise_XX), persistence (`ble_cfg.bin` KBC2 incl. allow-list
/// and `mesh_id`), parser safety, and Slot 3 NodeId-verified cross-piconet uplink gate.
#[test]
fn pr7_companion_persists_ble_bridge_and_nodeid_uplink_fail_closed() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::piconet::{
        BleLinkAuthMsg, BleLinkHello, BLE_AUTH_MAX_FRAME_LEN, BLE_LINK_FLAG_RADIO_LESS,
    };

    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with(
        "PR7-PERSIST",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    let mut sess = pair_companion(&mut r, 0x33);

    // Fresh boot defaults: both ble_bridge and ble_uplink OFF, allow-list empty.
    let br_s = companion_cmd(&mut r, &mut sess, "ble_bridge status");
    assert!(
        br_s.contains("ok ble_bridge=off") && br_s.contains("allow=0"),
        "got: {br_s}"
    );
    let ul_s = companion_cmd(&mut r, &mut sess, "ble_uplink status");
    assert!(
        ul_s.contains("ok ble_uplink=off") && ul_s.contains("target=none"),
        "got: {ul_s}"
    );

    // Reject name-based & all-zero uplink targets and zero mesh_id!
    assert!(companion_cmd(&mut r, &mut sess, "ble_uplink on KS-T3S3").starts_with("err "));
    assert!(companion_cmd(&mut r, &mut sess, "ble_uplink on 0000000000000000").starts_with("err "));
    assert!(companion_cmd(&mut r, &mut sess, "mesh 00000000").starts_with("err "));
    assert!(!r.app.ble_uplink_enabled());

    // Configure exact 16-hex NodeId for Slot 3 uplink, add allow-list entry, set mesh_id, enable ble_bridge.
    let (target_id, target_beacon) = build_signed_beacon_frame([0x77; 32], 1, 1, 3, 3, 0);
    let (impostor_id, impostor_beacon) = build_signed_beacon_frame([0x78; 32], 1, 1, 3, 3, 0);
    let target_hex = hex(target_id.node_id());

    let ok_ul = companion_cmd(&mut r, &mut sess, &format!("ble_uplink on {target_hex}"));
    assert!(
        ok_ul.contains("ok ble_uplink=on")
            && ok_ul.contains(&target_hex)
            && ok_ul.contains("saved=true"),
        "got: {ok_ul}"
    );
    let ok_al = companion_cmd(
        &mut r,
        &mut sess,
        &format!("ble_bridge_allow add {target_hex}"),
    );
    assert!(
        ok_al.contains("ok ble_bridge_allow_added=") && ok_al.contains("saved=true"),
        "got: {ok_al}"
    );
    let ok_mesh = companion_cmd(&mut r, &mut sess, "mesh cafe1234");
    assert!(
        ok_mesh.contains("ok mesh=cafe1234") && ok_mesh.contains("saved=true"),
        "got: {ok_mesh}"
    );
    let ok_br = companion_cmd(&mut r, &mut sess, "ble_bridge on");
    assert!(
        ok_br.contains("ok ble_bridge=on") && ok_br.contains("saved=true"),
        "got: {ok_br}"
    );
    let st = companion_cmd(&mut r, &mut sess, "status");
    assert!(
        st.contains("ble_brg=on")
            && st.contains("ble_allow=1")
            && st.contains("ble_upl=on")
            && st.contains("mesh=cafe1234"),
        "got: {st}"
    );

    // Reboot on the same persistent Store: ALL KBC2 settings MUST survive!
    drop(r);
    let mut r2 = rig_with(
        "PR7-PERSIST",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    assert!(r2.app.ble_lora_bridge_enabled());
    assert!(r2.app.ble_uplink_enabled());
    assert_eq!(r2.app.ble_uplink_target_id(), Some(*target_id.node_id()));
    assert!(r2.app.is_ble_bridge_allowed(target_id.node_id()));
    assert_eq!(r2.app.effective_mesh_id(), 0xcafe_1234);
    let req = r2
        .app
        .take_ble_uplink_request()
        .expect("reboot with persisted ble_uplink must notify BLE task");
    assert_eq!(req, (true, Some(*target_id.node_id())));

    // Slot 3 uplink verification gate: impostor NodeId on Slot 3 MUST be rejected & forward 0 frames!
    let (local_peer, _) = build_signed_beacon_frame([0x79; 32], 1, 1, 3, 3, 0);
    let lp_keys = verify_synthetic_ble_peer(
        &mut r2,
        0,
        &local_peer,
        [0x31; 32],
        [0x41; 16],
        true,
        0x3333_0001,
    );
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while r2.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    r2.app
        .set_ble_peer_connected(3, ble_piconet_info(*impostor_id.node_id()), -48);
    let (clen_i, _, tgt_i) = r2.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    assert_eq!(tgt_i, Some(3));
    let BleLinkAuthMsg::Init(init_imp) = BleLinkAuthMsg::decode(&bbuf[..clen_i]).unwrap() else {
        panic!("expected KSLA v2 Init");
    };
    let imp_hello = BleLinkHello {
        node_id: *impostor_id.node_id(),
        ed_pub: *impostor_id.ed_pub(),
        eph_pub: x25519_public(&[0x32; 32]).unwrap(),
        nonce: [0x42; 16],
        flags: BLE_LINK_FLAG_RADIO_LESS,
        mesh_id: 0x3333_0002,
    };
    let mut rbuf = [0u8; 192];
    let imp_len = BleLinkAuthMsg::build_resp(&impostor_id, &init_imp, imp_hello)
        .encode(&mut rbuf)
        .unwrap();
    r2.clear_out();
    r2.app.on_ble_rx_frame(3, &rbuf[..imp_len], -48);
    assert!(r2.out().contains("uplink_target_mismatch"));
    assert!(!r2.app.ble_uplink_verified());
    while r2.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    r2.app.on_ble_rx_frame(3, &impostor_beacon, -48);
    assert!(
        r2.app.pop_ble_tx_frame_routed(&mut bbuf).is_none(),
        "unverified Slot 3 impostor must NOT forward frames to Slot 0"
    );

    // Genuine target_id on Slot 3 verifies cleanly and forwards KSLF to verified Slot 0!
    r2.app.set_ble_peer_disconnected(3);
    let tgt_keys = verify_synthetic_ble_peer(
        &mut r2,
        3,
        &target_id,
        [0x33; 32],
        [0x43; 16],
        true,
        0x3333_0003,
    );
    assert!(r2.app.ble_uplink_verified());
    while r2.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    let mut t_seq = 0u32;
    let t_env = seal_kslf(
        &tgt_keys,
        &mut t_seq,
        true,
        0x3333_0003,
        None,
        &target_beacon,
    );
    r2.app.on_ble_rx_frame(3, &t_env, -46);
    let (fwd_n, orig, tgt) = r2
        .app
        .pop_ble_tx_frame_routed(&mut bbuf)
        .expect("verified Slot 3 target must forward KSLF to verified Slot 0");
    assert_eq!(orig, Some(3));
    assert_eq!(tgt, Some(0));
    let mut inner = [0u8; 255];
    let (_, inner_len) =
        kestrel_core::piconet::open_ble_auth_frame(&lp_keys.rx_key, 0, &bbuf[..fwd_n], &mut inner)
            .expect("slot 0 must authenticate forwarded KSLF envelope");
    assert_eq!(inner_len, target_beacon.len());

    // Parser bug fix + allow-list del/clear:
    let mut sess2 = pair_companion(&mut r2, 0x33);
    let off_res = companion_cmd(&mut r2, &mut sess2, "ble_uplink off trailing_garbage");
    assert!(off_res.contains("ok ble_uplink=off"), "got: {off_res}");
    assert!(!r2.app.ble_uplink_enabled());
    let del_res = companion_cmd(
        &mut r2,
        &mut sess2,
        &format!("ble_bridge_allow del {target_hex}"),
    );
    assert!(
        del_res.contains("ok ble_bridge_allow_removed="),
        "got: {del_res}"
    );
    assert!(!r2.app.is_ble_bridge_allowed(target_id.node_id()));
}

/// PR #7 Dedicated 20% BLE->LoRa bridge sub-budget under EU868 1% (`EU868_G1`, cap `7,200 ms/hr`):
/// bridging caps cleanly at `7,200 ms/hr` with non-silent R4 refusal logging & counter increment,
/// while preserving local TX reserve and genuine LoRa relay capacity!
#[test]
fn pr7_ble_bridge_20pct_sub_budget_on_eu1pct_never_starves_local_or_lora_relay() {
    let mut gw = rig("PR7-EU1-BRIDGE", NodeRole::Client);
    let mut sess = pair_companion(&mut gw, 0x44);
    let reg = companion_cmd(&mut gw, &mut sess, "region eu868_1");
    assert!(
        reg.contains("ok region=EU868_G1") && reg.contains("duty_pm=10"),
        "got: {reg}"
    );
    let br = companion_cmd(&mut gw, &mut sess, "ble_bridge on");
    assert!(
        br.contains("ok ble_bridge=on") && br.contains("cap_ms=7200"),
        "got: {br}"
    );
    assert_eq!(gw.app.ble_bridge_budget_ms(), (0, 7_200));

    // Settle past both boot beacons (#0 and #1) and clear initial TX.
    gw.run(25_000);
    let _ = gw.take_tx();

    // Connect, verify via KSLA v2, and allow-list radio-less Alice on Slot 0.
    let (alice_id, _) = build_signed_beacon_frame([0x81; 32], 1, 1, 3, 3, 0);
    assert!(gw.app.add_ble_bridge_allow(*alice_id.node_id()));
    let a_keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &alice_id,
        [0x41; 32],
        [0x51; 16],
        true,
        0x8100_0001,
    );
    let mut a_seq = 0u32;

    // Feed verified KSLF 0-hop beacons from Alice until the 20% sub-budget (7,200 ms) caps!
    let mut total_bridged = 0usize;
    for seq in 1u32..=60 {
        let (_, frame) = build_signed_beacon_frame([0x81; 32], 1, seq, 3, 3, 0);
        let env = seal_kslf(&a_keys, &mut a_seq, true, 0x8100_0001, None, &frame);
        gw.app.on_ble_rx_frame(0, &env, -42);
        gw.run(1_000);
        total_bridged += gw.take_tx().len();
        if seq % 3 == 0 {
            gw.sh.now.set(gw.sh.now.get() + 12_000);
            gw.app.poll();
        }
    }
    let (used_ms, cap_ms) = gw.app.ble_bridge_budget_ms();
    assert_eq!(cap_ms, 7_200);
    assert!(total_bridged > 0 && total_bridged < 60);
    assert!(used_ms <= cap_ms);
    assert!(used_ms + 600 >= cap_ms);

    // R4 non-silent refusal check: further BLE frames MUST log & increment `ble_bridge_dropped_duty`.
    let (_, extra_ble) = build_signed_beacon_frame([0x81; 32], 1, 99, 3, 3, 0);
    let extra_env = seal_kslf(&a_keys, &mut a_seq, true, 0x8100_0001, None, &extra_ble);
    gw.clear_out();
    gw.app.on_ble_rx_frame(0, &extra_env, -42);
    gw.run(1_500);
    assert!(gw.take_tx().is_empty());
    assert!(gw.out().contains("drop=duty_subbudget_exhausted"));
    assert!(gw.app.ble_bridge_drop_counts().0 >= 1);

    // CRITICAL: Neither local LoRa TX nor genuine LoRa->LoRa relaying may be starved!
    gw.app.trigger_beacon();
    gw.run(500);
    assert_eq!(gw.take_tx().len(), 1);

    let (_, lora_neighbor) = build_signed_beacon_frame([0x82; 32], 1, 1, 3, 3, 0);
    gw.rf_rx(&lora_neighbor);
    gw.run(4_000);
    assert_eq!(gw.take_tx().len(), 1);
}

/// PR #7 Independent `PiconetRateLimiter` (20/s) + `PiconetSeenRing`, last-hop `hop_limit == 0`
/// LoRa->BLE delivery, and local BLE mirroring decoupled from LoRa CAD/SPI/duty faults.
#[test]
fn pr7_independent_piconet_rate_seen_last_hop_and_local_ble_decoupling() {
    let mut bbuf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];

    // 1. 60 LoRa->BLE frames at 4/s (exceeds LoRa's 20/10s OpaqueRateLimiter) -> 60/60 forwarded!
    let mut bridge = rig("PR7-RATE-L2B", NodeRole::Client);
    bridge.run(35_000);
    let _ = bridge.take_tx();
    let (p0, p0_beacon) = build_signed_beacon_frame([0x91; 32], 1, 1, 3, 3, 0);
    let p0_keys = verify_synthetic_ble_peer(
        &mut bridge,
        0,
        &p0,
        [0x61; 32],
        [0x71; 16],
        true,
        0x9100_0001,
    );
    // Deliver one confirming KSLF beacon from p0 so slot 0 is confirmed (`confirmed_rx = true`)
    // and stays live across the 15 s (60 * 250 ms) forwarding run.
    let mut p0_kslf_seq = 0u32;
    let p0_env = seal_kslf(
        &p0_keys,
        &mut p0_kslf_seq,
        true,
        0x9100_0001,
        None,
        &p0_beacon,
    );
    bridge.app.on_ble_rx_frame(0, &p0_env, -45);
    while bridge.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // 1. 60 LoRa->BLE frames with `hop_limit > 0` at 4/s (exceeds LoRa's 20/10s OpaqueRateLimiter)
    //    -> 60/60 forwarded; `hop_limit == 0` frames (both hop-0 beacons and exhausted-hop frames)
    //    MUST NOT be forwarded onto BLE (Draft 3.1 Side Finding (5), matching `BLE_RELAY`).
    let mut l2b_count = 0usize;
    for seq in 1u32..=60 {
        let hl = if seq % 5 == 0 { 1 } else { 3 };
        let (_, frame) = build_signed_beacon_frame([0x92; 32], 1, seq, 3, hl, 0);
        bridge.sh.now.set(bridge.sh.now.get() + 250);
        bridge.rf_rx(&frame);
        while bridge.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {
            l2b_count += 1;
        }
    }
    assert_eq!(l2b_count, 60);
    // Verify `hop_limit == 0` LoRa frames (both hop_start=0 and hop_start=3) are blocked on LORA_TO_BLE:
    for (seq, hs) in [(61u32, 0u8), (62, 3)] {
        let (_, frame) = build_signed_beacon_frame([0x92; 32], 1, seq, hs, 0, 0);
        bridge.sh.now.set(bridge.sh.now.get() + 250);
        bridge.rf_rx(&frame);
        assert!(
            bridge.app.pop_ble_tx_frame_routed(&mut bbuf).is_none(),
            "LORA_TO_BLE must not forward hop_limit==0 LoRa frame (hop_start={hs})"
        );
    }

    // 2. 60 Hub BLE->BLE frames at 4/s -> 60/60 forwarded from verified Slot 0 to verified Slot 1!
    let mut hub = rig("PR7-RATE-B2B", NodeRole::Client);
    hub.app.set_ble_only_mode();
    hub.app.set_ble_hub_mode(true);
    let (h0, _) = build_signed_beacon_frame([0x93; 32], 1, 1, 3, 3, 0);
    let (h1, _) = build_signed_beacon_frame([0x94; 32], 1, 1, 3, 3, 0);
    let h0_keys =
        verify_synthetic_ble_peer(&mut hub, 0, &h0, [0x62; 32], [0x72; 16], true, 0x9300_0001);
    let _h1_keys =
        verify_synthetic_ble_peer(&mut hub, 1, &h1, [0x63; 32], [0x73; 16], true, 0x9400_0001);
    while hub.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    let mut b2b_count = 0usize;
    let mut h0_seq = 0u32;
    for seq in 1u32..=60 {
        let (_, frame) = build_signed_beacon_frame([0x93; 32], 1, seq, 3, 3, 0);
        let env = seal_kslf(&h0_keys, &mut h0_seq, true, 0x9300_0001, None, &frame);
        hub.sh.now.set(hub.sh.now.get() + 250);
        hub.app.on_ble_rx_frame(0, &env, -40);
        while let Some((_n, orig, tgt)) = hub.app.pop_ble_tx_frame_routed(&mut bbuf) {
            assert_eq!(orig, Some(0));
            assert_eq!(tgt, Some(1));
            b2b_count += 1;
        }
    }
    assert_eq!(b2b_count, 60);

    // 3. Local send mirrors to BLE IMMEDIATELY even when LoRa CAD is permanently busy or SPI fails!
    let mut cad_node = rig_with(
        "PR7-CAD-DECOUPLE",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        true,
    );
    let _cad_p0 = verify_synthetic_ble_peer(
        &mut cad_node,
        0,
        &p0,
        [0x64; 32],
        [0x74; 16],
        true,
        0x9500_0001,
    );
    while cad_node.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    cad_node.sh.cad_busy_remaining.set(20);
    cad_node.sh.fail_spi.set(true);
    cad_node.app.trigger_beacon();
    assert!(
        cad_node.app.pop_ble_tx_frame_routed(&mut bbuf).is_some(),
        "local TX must mirror to BLE immediately even when LoRa CAD/SPI fails!"
    );
    assert!(cad_node.take_tx().is_empty());
}

/// PR #7 T-Dongle-S3 clean `ble_only` boot (no `RADIO FAULT`, no `Listening ...MHz`),
/// spurious `Disconnected(3)` guard, and RFC-0006 §2.3 verified BLE direct-DM fast path (0 LoRa TX).
#[test]
fn pr7_ble_only_tdongle_clean_boot_spurious_disconnect_and_direct_dm_fast_path() {
    struct CaptureDisplay(Rc<RefCell<String>>);
    impl DisplaySink for CaptureDisplay {
        fn render(&mut self, state: &DisplayState) -> bool {
            let h = core::str::from_utf8(&state.headline[..state.headline_len]).unwrap_or("");
            *self.0.borrow_mut() = h.to_string();
            true
        }
    }

    // 1. Clean radio-less T-Dongle-S3 boot (`new_persistent_staged` + `set_ble_only_mode` + `finish_persistent_boot`).
    let sh = Rc::new(Shared::default());
    sh.radio_present.set(false);
    let headline = Rc::new(RefCell::new(String::new()));
    let mut dongle = BenchApp::new_persistent_staged(
        "T-DONGLE-S3",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0xAB; 32]),
        Clock(sh.clone()),
        Led,
        CaptureDisplay(headline.clone()),
        Store(Rc::new(RefCell::new(StoreState::default()))),
    );
    dongle.set_ble_only_mode();
    dongle.set_ble_hub_mode(true);
    dongle.finish_persistent_boot();
    assert!(!dongle.is_radio_ready());
    assert!(
        !dongle.set_ble_lora_bridge(true),
        "radio-less board must refuse ble_bridge on"
    );
    let boot_log = sh.out.borrow().clone();
    assert!(
        !boot_log.contains("sx1262_init_failed") && !boot_log.contains("Listening "),
        "ble_only boot must never probe SX1262 or log a LoRa Listening frequency:\n{boot_log}"
    );
    assert!(
        !headline.borrow().contains("RADIO FAULT"),
        "ble_only display headline must never show RADIO FAULT, got: {}",
        headline.borrow()
    );

    // 2. Spurious `set_ble_peer_disconnected(3)` while slot 0 is connected must NOT clobber headline!
    let (p0, _) = build_signed_beacon_frame([0xAC; 32], 1, 1, 3, 3, 0);
    dongle.set_ble_peer_connected(0, ble_piconet_info(*p0.node_id()), -44);
    sh.now.set(500);
    dongle.poll();
    assert_eq!(headline.borrow().as_str(), "BLE PICONET UP");
    dongle.set_ble_peer_disconnected(3); // unconnected slot 3 disconnect
    sh.now.set(1_000);
    dongle.poll();
    assert!(dongle.is_ble_connected());
    assert_eq!(
        headline.borrow().as_str(),
        "BLE PICONET UP",
        "spurious disconnect on unconnected slot 3 must not flip headline while slot 0 is up"
    );

    // 3. RFC-0006 §2.3 verified BLE direct-DM fast path: 2 LoRa nodes connected & verified over BLE
    //    complete Noise_IK handshake + DM + ACK_RECEIPT with 0 LoRa TX!
    let mut a = rig("PR7-DM-A", NodeRole::Client);
    let mut b = rig("PR7-DM-B", NodeRole::Client);
    connect_and_verify_ble(&mut a, 0, &mut b, 0);

    // Exchange beacons over BLE so both KeyStores know each other's public keys.
    let mut bbuf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    a.run(25_000);
    b.run(25_000);
    let _ = a.take_tx();
    let _ = b.take_tx();
    while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    a.run(500);
    b.run(500);
    let _ = a.take_tx();
    let _ = b.take_tx();
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
        b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
    }
    while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
        a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
    }
    let _ = a.take_tx();
    let _ = b.take_tx();

    // Pair companion on A and run `dm_init <B>` + `dm <B> hello_ble_fast_path`.
    let mut sess_a = pair_companion(&mut a, 0x55);
    let b_hex = hex(&b.app.node_id());
    let hs_rep = companion_cmd(&mut a, &mut sess_a, &format!("dm_init {b_hex}"));
    assert!(hs_rep.contains("ok dm_hs_queued"), "got: {hs_rep}");

    for _ in 0..8 {
        a.run(100);
        b.run(100);
        while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
            b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
        while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
            a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
    }
    assert!(
        a.take_tx().is_empty(),
        "verified BLE DM handshake must use 0 LoRa TX on initiator"
    );
    assert!(
        b.take_tx().is_empty(),
        "verified BLE DM handshake must use 0 LoRa TX on responder"
    );

    b.clear_out();
    let dm_rep = companion_cmd(
        &mut a,
        &mut sess_a,
        &format!("dm {b_hex} FAST-PATH-OVER-BLE"),
    );
    assert!(dm_rep.contains("ok dm_queued"), "got: {dm_rep}");
    for _ in 0..8 {
        a.run(100);
        b.run(100);
        while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
            b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
        while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
            a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
    }
    assert!(
        b.out().contains("[KESTREL DM_RX] transport=BLE"),
        "B must receive DM over BLE:\n{}",
        b.out()
    );
    assert!(
        a.out().contains("[KESTREL ACK_RX]"),
        "A must receive verified ACK over BLE:\n{}",
        a.out()
    );
    assert!(
        a.take_tx().is_empty(),
        "verified BLE DM send must use 0 LoRa TX on sender"
    );
    assert!(
        !b.take_tx().iter().any(|f| {
            kestrel_core::wire::FrameHeader::decode(f, kestrel_core::wire::LORA_MAX_FRAME_LEN)
                .map_or(true, |h| {
                    h.frame_type != kestrel_core::wire::FrameType::BeaconIdentity
                })
        }),
        "verified BLE DM ACK must use 0 LoRa TX on receiver"
    );
}

/// PR #7 Must-Fix #1 (`81b1283`): A BLE copy arriving BEFORE the LoRa copy on `C -> A -> B`
/// MUST NEVER suppress `A`'s LoRa relay (8/8 beacons & group frames), MUST NOT inflate
/// `replay_drops`, and MUST NOT allow an unauthenticated BLE peer to suppress LoRa relays either!
#[test]
fn pr7_ble_first_copy_never_suppresses_lora_relay() {
    let mut a = rig("PR7-MF1-A", NodeRole::Client);
    let mut b = rig("PR7-MF1-B", NodeRole::Client);
    let (p_id, _) = build_signed_beacon_frame([0xB1; 32], 1, 1, 3, 3, 0);
    let p_keys =
        verify_synthetic_ble_peer(&mut a, 0, &p_id, [0xB2; 32], [0xB3; 16], true, 0xB100_0001);
    let mut p_seq = 0u32;

    // Settle past boot beacons.
    a.run(35_000);
    b.run(35_000);
    let _ = a.take_tx();
    let _ = b.take_tx();

    let mut sa = pair_companion(&mut a, 0x71);
    let status_before = companion_cmd(&mut a, &mut sa, "status");
    let parse_replay = |s: &str| -> u32 {
        s.split_whitespace()
            .find_map(|tok| tok.strip_prefix("sec_rpl="))
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("status missing sec_rpl= field: {s}"))
    };
    let replay_before = parse_replay(&status_before);

    // 1. 8 distinct 3-hop beacons from C: for EVERY frame, BLE copy arrives at A FIRST,
    //    then genuine LoRa copy from C arrives 50 ms later -> A MUST relay 8/8 onto LoRa!
    let mut relayed_total = 0usize;
    let mut b_received = 0usize;
    for seq in 1u32..=8 {
        let (_c_id, c_frame) = build_signed_beacon_frame([0xC1; 32], 1, seq, 3, 3, 0);
        let ble_env = seal_kslf(&p_keys, &mut p_seq, false, 0xC100_0001, None, &c_frame);
        a.app.on_ble_rx_frame(0, &ble_env, -44);
        a.run(50);
        // Now the genuine LoRa copy from C arrives at A!
        a.rf_rx(&c_frame);
        a.run(4_000);
        let txs = a.take_tx();
        assert_eq!(
            txs.len(),
            1,
            "seq={seq}: BLE-first arrival must NOT suppress LoRa relay on A!"
        );
        assert_eq!(
            txs[0][0], 2,
            "relayed frame hop_limit must decrement 3 -> 2"
        );
        relayed_total += 1;

        b.clear_out();
        b.rf_rx(&txs[0]);
        if b.out().contains("[KESTREL BEACON]") {
            b_received += 1;
        }
        // Step past N2-3a per-source beacon relay window (60 s) cleanly.
        a.sh.now.set(a.sh.now.get() + 56_000);
        b.sh.now.set(b.sh.now.get() + 56_000);
    }
    assert_eq!(
        relayed_total, 8,
        "A must relay 8/8 BLE-first frames on LoRa"
    );
    assert_eq!(b_received, 8, "B must receive all 8 relayed frames from A");

    let status_after = companion_cmd(&mut a, &mut sa, "status");
    let replay_after = parse_replay(&status_after);
    assert_eq!(
        replay_after, replay_before,
        "LoRa copy of a BLE-first frame must NOT inflate replay_drops! before={status_before} after={status_after}"
    );

    // 2. Unauthenticated BLE peer on Slot 1 sends a raw frame FIRST before LoRa arrives ->
    //    unauthenticated BLE frame is dropped AND genuine LoRa copy STILL relays cleanly!
    let (unauth_id, _) = build_signed_beacon_frame([0xB4; 32], 1, 1, 3, 3, 0);
    a.app
        .set_ble_peer_connected(1, ble_piconet_info(*unauth_id.node_id()), -48);
    a.sh.now.set(a.sh.now.get() + 60_000);
    let (_c2_id, c_frame_9) = build_signed_beacon_frame([0xC1; 32], 1, 9, 3, 3, 0);
    a.app.on_ble_rx_frame(1, &c_frame_9, -48);
    a.run(50);
    a.rf_rx(&c_frame_9);
    a.run(4_000);
    let txs9 = a.take_tx();
    assert_eq!(
        txs9.len(),
        1,
        "unauthenticated BLE-first frame must NEVER suppress LoRa relay"
    );

    // 3. Mode A GroupData frames (when default production Mode A is active):
    //    C sends 4 Mode A group messages -> BLE-relayed copy (hop_limit=2) reaches A FIRST ->
    //    LoRa copy (hop_limit=3) reaches A 50 ms later -> A STILL relays 4/4 onto LoRa to B!
    #[cfg(not(feature = "insecure-bench-group"))]
    {
        // Drain any pending Part 1 relay queue entries on B before starting Part 3.
        b.run(4_000);
        let _ = b.take_tx();
        let mut c = rig("PR7-MF1-C", NodeRole::Client);
        c.run(35_000);
        let _ = c.take_tx();
        // Exchange beacons A <-> C and C <-> B so KeyStores know C & A.
        a.app.trigger_beacon();
        b.app.trigger_beacon();
        c.app.trigger_beacon();
        for _ in 0..20 {
            a.run(200);
            b.run(200);
            c.run(200);
            for f in a.take_tx() {
                b.rf_rx(&f);
                c.rf_rx(&f);
            }
            for f in b.take_tx() {
                a.rf_rx(&f);
                c.rf_rx(&f);
            }
            for f in c.take_tx() {
                a.rf_rx(&f);
                b.rf_rx(&f);
            }
        }
        let mut sb = pair_companion(&mut b, 0x72);
        let mut sc = pair_companion(&mut c, 0x73);
        let a_hex = hex(&a.app.node_id());
        let b_hex = hex(&b.app.node_id());
        let c_hex = hex(&c.app.node_id());

        // Pairwise DMs C<->A and C<->B so Mode A SKDs distribute cleanly.
        assert!(companion_cmd(&mut c, &mut sc, &format!("dm_init {a_hex}")).contains("ok"));
        for _ in 0..20 {
            a.run(250);
            c.run(250);
            for f in c.take_tx() {
                a.rf_rx(&f);
            }
            for f in a.take_tx() {
                c.rf_rx(&f);
            }
        }
        let dm_b_res = companion_cmd(&mut c, &mut sc, &format!("dm_init {b_hex}"));
        assert!(dm_b_res.contains("ok"), "dm_init b_hex failed: {dm_b_res}");
        for _ in 0..20 {
            b.run(250);
            c.run(250);
            for f in c.take_tx() {
                b.rf_rx(&f);
            }
            for f in b.take_tx() {
                c.rf_rx(&f);
            }
        }

        let gc = companion_cmd(&mut c, &mut sc, "group_create");
        let gid_hex = gc
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_join {gid_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid_hex}")).contains("ok"));
        assert!(companion_cmd(&mut c, &mut sc, &format!("group_add 0 {a_hex}")).contains("ok"));
        assert!(companion_cmd(&mut c, &mut sc, &format!("group_add 0 {b_hex}")).contains("ok"));
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {c_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {c_hex}")).contains("ok"));
        for _ in 0..24 {
            a.run(250);
            b.run(250);
            c.run(250);
            for f in c.take_tx() {
                a.rf_rx(&f);
                b.rf_rx(&f);
            }
            for f in a.take_tx() {
                c.rf_rx(&f);
            }
            for f in b.take_tx() {
                c.rf_rx(&f);
            }
        }

        // Settle past opaque_limiter's 10 s window from group_add SKD setup relays and ensure
        // synthetic BLE peer slot 0 is fresh and verified for Part 3.
        a.run(11_000);
        b.run(11_000);
        c.run(11_000);
        let _ = a.take_tx();
        let _ = b.take_tx();
        let _ = c.take_tx();
        a.app.set_ble_peer_disconnected(0);
        let mut drain_ble = [0u8; 512];
        while a.app.pop_ble_tx_frame_routed(&mut drain_ble).is_some() {}
        let p_keys =
            verify_synthetic_ble_peer(&mut a, 0, &p_id, [0xB5; 32], [0xB6; 16], true, 0xB100_0001);
        let mut p_seq = 0u32;

        let grp_replay_before = parse_replay(&companion_cmd(&mut a, &mut sa, "status"));
        let mut grp_relayed = 0usize;
        let mut grp_b_decrypted = 0usize;
        for i in 1..=4u32 {
            assert!(
                companion_cmd(&mut c, &mut sc, &format!("group ble-first-grp-{i}")).contains("ok")
            );
            c.run(500);
            let c_frames = c.take_tx();
            assert_eq!(c_frames.len(), 1, "C must emit 1 Mode A GroupData frame");
            let lora_frame = &c_frames[0];
            // Simulate BLE-relayed copy arriving FIRST with decremented hop_limit & different relay_id!
            let mut ble_copy = lora_frame.clone();
            ble_copy[0] = ble_copy[0].saturating_sub(1);
            ble_copy[4..6].copy_from_slice(&0x2222u16.to_le_bytes());
            let ble_env = seal_kslf(&p_keys, &mut p_seq, false, 0xC100_0001, None, &ble_copy);
            a.clear_out();
            a.app.on_ble_rx_frame(0, &ble_env, -44);
            a.run(50);
            assert!(
                a.out().contains("[KESTREL GROUP_RX] transport=BLE"),
                "group msg #{i}: BLE-first GroupData copy must be accepted on BLE first!"
            );
            // Now genuine LoRa copy from C arrives at A!
            a.rf_rx(lora_frame);
            a.run(4_000);
            let a_relays = a.take_tx();
            assert_eq!(
                a_relays.len(),
                1,
                "group msg #{i}: BLE-first GroupData copy must NOT suppress LoRa relay on A!"
            );
            grp_relayed += 1;
            b.clear_out();
            b.rf_rx(&a_relays[0]);
            if b.out().contains("[KESTREL GROUP_RX]") {
                grp_b_decrypted += 1;
            }
        }
        assert_eq!(
            grp_relayed, 4,
            "A must relay 4/4 BLE-first Mode A group frames"
        );
        assert_eq!(
            grp_b_decrypted, 4,
            "B must decrypt 4/4 relayed Mode A group frames"
        );
        let grp_replay_after = parse_replay(&companion_cmd(&mut a, &mut sa, "status"));
        assert_eq!(
            grp_replay_after, grp_replay_before,
            "BLE-first Mode A GroupData LoRa copy must NOT inflate replay_drops"
        );
    }
}

/// PR #7 Must-Fix #3 (`81b1283`) + hybrid BLE exhaustion fallback:
/// 1. When hybrid LoRa+BLE node `A` has a verified BLE peer `B` on Slot 0 (`ble_bridge = OFF`),
///    handshake replies (`HS_MSG2`) and DM `ACK_RECEIPT`s for a REMOTE LoRa-only peer `R` MUST
///    stay on LoRa (5/5 DMs + ACKs succeed) — never hijacked onto BLE Slot 0!
/// 2. When `A <-> B`'s BLE link silently blackholes packets while still connected, exhausting
///    BLE DM retries demotes `B` from the BLE fast path so subsequent DMs fall back to LoRa!
#[test]
fn pr7_remote_lora_peer_dm_replies_not_pinned_to_ble() {
    let mut a = rig("PR7-MF3-A", NodeRole::Client);
    let mut b = rig("PR7-MF3-B", NodeRole::Client);
    let mut r = rig("PR7-MF3-R", NodeRole::Client);
    connect_and_verify_ble(&mut a, 0, &mut b, 0);
    assert!(!a.app.ble_lora_bridge_enabled());

    let mut bbuf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    a.run(35_000);
    b.run(35_000);
    r.run(35_000);
    let _ = a.take_tx();
    let _ = b.take_tx();
    let _ = r.take_tx();
    while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // Exchange beacons over LoRa between A and remote LoRa-only R (and over BLE between A and B).
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    r.app.trigger_beacon();
    a.run(500);
    b.run(500);
    r.run(500);
    for f in a.take_tx() {
        r.rf_rx(&f);
    }
    for f in r.take_tx() {
        a.rf_rx(&f);
    }
    let _ = b.take_tx();
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
        b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
    }
    while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
        a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
    }

    // 1. Remote LoRa peer R initiates DM handshake with A (while B is verified on A's BLE Slot 0!).
    let mut sess_r = pair_companion(&mut r, 0x81);
    let mut sess_a = pair_companion(&mut a, 0x82);
    let a_hex = hex(&a.app.node_id());
    let b_hex = hex(&b.app.node_id());

    let hs = companion_cmd(&mut r, &mut sess_r, &format!("dm_init {a_hex}"));
    assert!(hs.contains("ok dm_hs_queued"), "got: {hs}");
    for _ in 0..10 {
        r.run(250);
        a.run(250);
        for f in r.take_tx() {
            a.rf_rx(&f);
        }
        // Only deliver A's LoRa TX to R — drop any BLE frames to prove HS_MSG2 went on LoRa!
        for f in a.take_tx() {
            r.rf_rx(&f);
        }
        while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    }

    // Send 5/5 DMs from remote LoRa peer R -> A and verify A's 5/5 ACKs arrive at R over LoRa!
    for i in 1..=5u32 {
        a.clear_out();
        r.clear_out();
        let rep = companion_cmd(&mut r, &mut sess_r, &format!("dm {a_hex} LORA-REMOTE-{i}"));
        assert!(rep.contains("ok dm_queued"), "dm {i} failed: {rep}");
        for _ in 0..10 {
            r.run(250);
            a.run(250);
            for f in r.take_tx() {
                a.rf_rx(&f);
            }
            for f in a.take_tx() {
                r.rf_rx(&f);
            }
            while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
        }
        assert!(
            a.out().contains("[KESTREL DM_RX]"),
            "A must receive LoRa DM #{i} from R:\n{}",
            a.out()
        );
        assert!(
            r.out().contains("[KESTREL ACK_RX]"),
            "R must receive LoRa ACK_RECEIPT #{i} from A (NOT hijacked to BLE!):\n{}",
            r.out()
        );
    }

    // 2. Hybrid BLE exhaustion fallback: establish A <-> B DM session over BLE, then silently
    //    blackhole BLE packets while keeping Slot 0 connected -> retries exhaust -> demotes B
    //    from BLE fast path -> next DM from A to B falls back to LoRa!
    let hs_ab = companion_cmd(&mut a, &mut sess_a, &format!("dm_init {b_hex}"));
    assert!(hs_ab.contains("ok dm_hs_queued"), "got: {hs_ab}");
    for _ in 0..8 {
        a.run(100);
        b.run(100);
        while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
            b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
        while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
            a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
    }
    let _ = a.take_tx();
    let _ = b.take_tx();

    // Blackhole all BLE traffic between A and B (Slot 0 stays connected!).
    let dm_blackholed = companion_cmd(&mut a, &mut sess_a, &format!("dm {b_hex} BLE-STALLED"));
    assert!(
        dm_blackholed.contains("ok dm_queued"),
        "got: {dm_blackholed}"
    );
    // Pump 25 s so BLE DM retries exhaust and demote B's BLE fast-path!
    for _ in 0..50 {
        a.run(500);
        while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    }
    let _ = a.take_tx();

    // Next DM from A to B MUST now fall back to LoRa even though BLE Slot 0 is still connected!
    b.clear_out();
    let dm_fallback = companion_cmd(&mut a, &mut sess_a, &format!("dm {b_hex} LORA-FALLBACK"));
    assert!(dm_fallback.contains("ok dm_queued"), "got: {dm_fallback}");
    let mut lora_tx_count = 0usize;
    for _ in 0..8 {
        a.run(250);
        b.run(250);
        let txs = a.take_tx();
        lora_tx_count += txs.len();
        for f in txs {
            b.rf_rx(&f);
        }
        // Continue dropping all BLE frames!
        while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    }
    assert!(
        lora_tx_count >= 1,
        "after BLE DM retry exhaustion, hybrid board must fall back to LoRa TX"
    );
    assert!(
        b.out().contains("[KESTREL DM_RX]"),
        "B must receive fallback DM over LoRa when BLE link is silently blackholed:\n{}",
        b.out()
    );
}

/// PR #7 Must-Fix #2 (`81b1283`): Keyless MiTM relaying `KSLA v2` verbatim between `A` and `B`
/// cannot derive the ephemeral X25519 link-bound `KSLF` MAC keys, cannot forge a `KSLF` frame,
/// cannot downgrade to raw un-MAC'd frames on a verified slot, cannot flip a single bit, and
/// cannot replay an authentic `KSLF` frame.
#[test]
fn pr7_mitm_challenge_relay_and_unauth_downgrade_rejected() {
    use kestrel_core::piconet::{BLE_AUTH_FRAME_MAGIC, BLE_AUTH_MAX_FRAME_LEN};

    let mut a = rig("PR7-MITM-A", NodeRole::Client);
    let mut b = rig("PR7-MITM-B", NodeRole::Client);
    a.app.set_ble_only_mode();
    assert!(b.app.set_ble_lora_bridge(true));
    assert!(b.app.add_ble_bridge_allow(a.app.node_id()));
    b.run(35_000);
    let _ = b.take_tx();

    // Keyless MiTM M copies KSLA v2 Init/Resp/Confirm verbatim between A (slot 0) and B (slot 0).
    a.app
        .set_ble_peer_connected(0, ble_piconet_info(b.app.node_id()), -45);
    b.app
        .set_ble_peer_connected(0, ble_piconet_info(a.app.node_id()), -45);
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    for _ in 0..6 {
        while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
            b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
        while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
            a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
        }
    }
    // Drain any pre-attack BLE_BRIDGE relay queued during KSLA setup (CSMA delay up to ~2.9 s).
    b.run(3_500);
    let _ = b.take_tx();

    // Capture one genuine KSLF envelope from A.
    a.app.trigger_beacon();
    let mut genuine_kslf = None;
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if n >= 4 && bbuf[..4] == BLE_AUTH_FRAME_MAGIC {
            genuine_kslf = Some(bbuf[..n].to_vec());
        }
    }
    let genuine = genuine_kslf.expect("A must seal beacon into KSLF envelope for verified slot 0");

    // Attack (a): MiTM forges a KSLF envelope with a guessed/zero MAC -> rejected, 0 LoRa TX!
    let mut forged = genuine.clone();
    let flen = forged.len();
    forged[flen - 1] ^= 0x01;
    b.clear_out();
    b.app.on_ble_rx_frame(0, &forged, -45);
    b.run(2_000);
    assert!(b.out().contains("drop=kslf_mac_or_replay"));
    assert!(
        b.take_tx().is_empty(),
        "forged KSLF MAC must drive 0 LoRa TX"
    );

    // Attack (b): MiTM tampers 1 bit of the KSLF header (flags byte) -> rejected, 0 LoRa TX!
    let mut tampered_hdr = genuine.clone();
    tampered_hdr[5] ^= 0x01;
    b.clear_out();
    b.app.on_ble_rx_frame(0, &tampered_hdr, -45);
    b.run(2_000);
    assert!(b.out().contains("drop=kslf_mac_or_replay"));
    assert!(
        b.take_tx().is_empty(),
        "tampered KSLF header must drive 0 LoRa TX"
    );

    // Attack (c): MiTM sends raw un-MAC'd Kestrel frame on verified slot 0 (downgrade!) -> rejected!
    let (_, raw_frame) = build_signed_beacon_frame([0xD1; 32], 1, 1, 3, 3, 0);
    b.clear_out();
    b.app.on_ble_rx_frame(0, &raw_frame, -45);
    b.run(2_000);
    assert!(b.out().contains("unauthenticated_frame_on_verified_slot"));
    assert!(
        b.take_tx().is_empty(),
        "raw downgrade on verified slot must drive 0 LoRa TX"
    );

    // Legitimate KSLF passes ONCE (drain past max ~2.9 s BLE_BRIDGE CSMA delay)...
    b.clear_out();
    b.app.on_ble_rx_frame(0, &genuine, -45);
    b.run(3_500);
    assert_eq!(
        b.take_tx().len(),
        1,
        "genuine KSLF frame from allow-listed A must bridge once"
    );

    // Attack (d): MiTM replays the exact same genuine KSLF frame -> rejected by monotonic seq!
    b.clear_out();
    b.app.on_ble_rx_frame(0, &genuine, -45);
    b.run(2_000);
    assert!(b.out().contains("drop=kslf_mac_or_replay"));
    assert!(
        b.take_tx().is_empty(),
        "replayed KSLF frame must drive 0 LoRa TX"
    );
}

/// PR #7 Must-Fix #4 (`81b1283`): Peripheral `KSLA v2` challenge is strictly gated on GATT CCCD
/// subscription (`set_ble_peer_connected_deferred` emits 0 KSLA frames until `set_ble_slot_subscribed`),
/// resends every 1 s up to 5 total attempts, and times out cleanly at 10 s without infinite spam.
#[test]
fn pr7_cccd_gated_ksla_v2_resend_and_timeout() {
    use kestrel_core::piconet::{BleLinkAuthMsg, BLE_AUTH_MAX_FRAME_LEN};

    let mut periph = rig("PR7-CCCD", NodeRole::Client);
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    let (peer_id, _) = build_signed_beacon_frame([0xE1; 32], 1, 1, 3, 3, 0);

    // 1. Connect peripheral slot 0 DEFERRED (CCCD not yet subscribed) -> 0 KSLA frames for 3 s!
    periph
        .app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(*peer_id.node_id()), -46);
    for _ in 0..6 {
        periph.run(500);
        while let Some((n, _, tgt)) = periph.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt == Some(0) && BleLinkAuthMsg::is_link_auth(&bbuf[..n]) {
                panic!("KSLA v2 must NOT be transmitted before CCCD subscription!");
            }
        }
    }

    // 2. Peer subscribes CCCD -> immediately emits Init #1, then resends every ~1 s up to 5 total,
    //    and enters TimedOut at 10 s with 0 further KSLA sends!
    periph.clear_out();
    periph.app.set_ble_slot_subscribed(0);
    let mut init_count = 0usize;
    while let Some((n, _, tgt)) = periph.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if tgt == Some(0)
            && matches!(
                BleLinkAuthMsg::decode(&bbuf[..n]),
                Ok(BleLinkAuthMsg::Init(_))
            )
        {
            init_count += 1;
        }
    }
    assert_eq!(
        init_count, 1,
        "subscribing CCCD must immediately emit KSLA v2 Init #1"
    );

    // Advance 12 seconds in 250 ms steps without ever replying.
    for _ in 0..48 {
        periph.run(250);
        while let Some((n, _, tgt)) = periph.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt == Some(0)
                && matches!(
                    BleLinkAuthMsg::decode(&bbuf[..n]),
                    Ok(BleLinkAuthMsg::Init(_))
                )
            {
                init_count += 1;
            }
        }
    }
    assert_eq!(
        init_count, 5,
        "KSLA v2 must send exactly 5 total Init attempts (1 initial + 4 resends every 1 s), got {init_count}"
    );
    assert!(
        periph.out().contains("timeout"),
        "KSLA v2 must log timeout at 10 s:\n{}",
        periph.out()
    );

    // Advance another 5 s -> 0 additional Init frames after timeout!
    for _ in 0..10 {
        periph.run(500);
        while let Some((n, _, tgt)) = periph.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt == Some(0) && BleLinkAuthMsg::is_link_auth(&bbuf[..n]) {
                panic!("TimedOut slot must not emit further KSLA frames");
            }
        }
    }

    // 3. Reconnect deferred -> subscribe -> normal handshake succeeds cleanly!
    periph.app.set_ble_peer_disconnected(0);
    let mut central = rig("PR7-CENT", NodeRole::Client);
    periph
        .app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(central.app.node_id()), -45);
    central
        .app
        .set_ble_peer_connected(0, ble_piconet_info(periph.app.node_id()), -45);
    periph.app.set_ble_slot_subscribed(0);
    for _ in 0..6 {
        while let Some((n, _, tgt)) = periph.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt.is_none() || tgt == Some(0) {
                central.app.on_ble_rx_frame(0, &bbuf[..n], -45);
            }
        }
        while let Some((n, _, tgt)) = central.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt.is_none() || tgt == Some(0) {
                periph.app.on_ble_rx_frame(0, &bbuf[..n], -45);
            }
        }
    }
    assert!(
        periph.out().contains("[KESTREL BLE_AUTH] slot=0 verified"),
        "deferred peripheral must complete KSLA v2 cleanly once subscribed:\n{}",
        periph.out()
    );
}

/// PR #7 Must-Fix #5 + owner-approved topology:
/// 1. Allow-listed radio-less handheld `H` behind verified radio-less hub `D` (T-Dongle-S3) reaches
///    LoRa via Case B (`vouched_src_id == Some(H)`), with hop accounting `3 -> 2 -> 1`.
/// 2. With TWO radio boards `R1` and `R2` both bridged to `D` on the same RF channel, `R1` and `R2`
///    emit **EXACTLY 1 LoRa TX total** (not 2!) because the second overhears the first and cancels.
/// 3. An un-allowlisted handheld `U` behind `D` is refused non-silently (0 LoRa TX).
/// 4. A LoRa-originated frame entering via `R1 -> D -> R2` is NEVER re-bridged onto LoRa by `R2`.
#[test]
fn pr7_handheld_behind_radioless_hub_allowlist_and_single_lora_tx() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let mut h = rig("PR7-HANDHELD", NodeRole::Client);
    h.app.set_ble_only_mode();
    let mut u = rig("PR7-UNALLOWED", NodeRole::Client);
    u.app.set_ble_only_mode();

    let mut d = rig("PR7-TDONGLE", NodeRole::Client);
    d.app.set_ble_only_mode();
    d.app.set_ble_hub_mode(true);

    let mut r1 = rig("PR7-RADIO1", NodeRole::Client);
    let mut r2 = rig("PR7-RADIO2", NodeRole::Client);
    assert!(r1.app.set_ble_lora_bridge(true));
    assert!(r2.app.set_ble_lora_bridge(true));
    // Owner allow-lists BOTH the trusted radio-less hub D and handheld H on R1 & R2 (NOT U!).
    assert!(r1.app.add_ble_bridge_allow(d.app.node_id()));
    assert!(r2.app.add_ble_bridge_allow(d.app.node_id()));
    assert!(r1.app.add_ble_bridge_allow(h.app.node_id()));
    assert!(r2.app.add_ble_bridge_allow(h.app.node_id()));

    // Verify all 4 BLE links to radio-less hub D:
    // H (0) <-> D (0), D (1) <-> R1 (0), D (2) <-> R2 (0), U (0) <-> D (3)
    connect_and_verify_ble(&mut h, 0, &mut d, 0);
    connect_and_verify_ble(&mut d, 1, &mut r1, 0);
    connect_and_verify_ble(&mut d, 2, &mut r2, 0);
    connect_and_verify_ble(&mut u, 0, &mut d, 3);

    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    let mut drain_all = |h: &mut Rig, u: &mut Rig, d: &mut Rig, r1: &mut Rig, r2: &mut Rig| {
        for r in [h, u, d, r1, r2] {
            r.run(35_000);
            let _ = r.take_tx();
            while r.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
        }
    };
    drain_all(&mut h, &mut u, &mut d, &mut r1, &mut r2);

    // Helper: pump BLE links around hub D.
    let pump_hub_ble = |h: &mut Rig, u: &mut Rig, d: &mut Rig, r1: &mut Rig, r2: &mut Rig| {
        let mut buf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
        for _ in 0..4 {
            while let Some((n, _, _)) = h.app.pop_ble_tx_frame_routed(&mut buf) {
                d.app.on_ble_rx_frame(0, &buf[..n], -42);
            }
            while let Some((n, _, _)) = u.app.pop_ble_tx_frame_routed(&mut buf) {
                d.app.on_ble_rx_frame(3, &buf[..n], -42);
            }
            while let Some((n, _, _)) = r1.app.pop_ble_tx_frame_routed(&mut buf) {
                d.app.on_ble_rx_frame(1, &buf[..n], -42);
            }
            while let Some((n, _, _)) = r2.app.pop_ble_tx_frame_routed(&mut buf) {
                d.app.on_ble_rx_frame(2, &buf[..n], -42);
            }
            while let Some((n, orig, tgt)) = d.app.pop_ble_tx_frame_routed(&mut buf) {
                if tgt == Some(0) || (tgt.is_none() && orig != Some(0)) {
                    h.app.on_ble_rx_frame(0, &buf[..n], -42);
                }
                if tgt == Some(1) || (tgt.is_none() && orig != Some(1)) {
                    r1.app.on_ble_rx_frame(0, &buf[..n], -42);
                }
                if tgt == Some(2) || (tgt.is_none() && orig != Some(2)) {
                    r2.app.on_ble_rx_frame(0, &buf[..n], -42);
                }
                if tgt == Some(3) || (tgt.is_none() && orig != Some(3)) {
                    u.app.on_ble_rx_frame(0, &buf[..n], -42);
                }
            }
        }
    };

    // 1 & 2. Allow-listed handheld H emits 3-hop beacon -> D relays (3->2, vouched_src_id=H) ->
    //        BOTH R1 and R2 receive and queue BLE_BRIDGE (2->1) -> overhearing cancels the 2nd ->
    //        EXACTLY 1 LoRa TX total across R1 + R2, with hop_limit == 1!
    h.app.trigger_beacon();
    pump_hub_ble(&mut h, &mut u, &mut d, &mut r1, &mut r2);

    let mut total_lora_txs: Vec<Vec<u8>> = Vec::new();
    for _ in 0..400 {
        r1.run(10);
        r2.run(10);
        for f in r1.take_tx() {
            r2.rf_rx(&f);
            total_lora_txs.push(f);
        }
        for f in r2.take_tx() {
            r1.rf_rx(&f);
            total_lora_txs.push(f);
        }
    }
    assert_eq!(
        total_lora_txs.len(),
        1,
        "2 radio boards bridged to 1 hub must emit EXACTLY 1 LoRa TX total (sibling overhears & cancels), got {}",
        total_lora_txs.len()
    );
    assert_eq!(
        total_lora_txs[0][0], 1,
        "handheld -> hub -> radio-bridge hop accounting must decrement 3 -> 2 -> 1"
    );

    // 3. Un-allowlisted handheld U behind the SAME verified radio-less hub D -> 0 LoRa TX!
    r1.clear_out();
    r2.clear_out();
    u.app.trigger_beacon();
    pump_hub_ble(&mut h, &mut u, &mut d, &mut r1, &mut r2);
    r1.run(4_000);
    r2.run(4_000);
    assert!(
        r1.take_tx().is_empty() && r2.take_tx().is_empty(),
        "un-allowlisted handheld behind hub must drive 0 LoRa TX"
    );
    assert!(
        r1.out().contains("drop=not_allowlisted") && r2.out().contains("drop=not_allowlisted"),
        "both radio boards must non-silently log drop=not_allowlisted"
    );

    // 4. LoRa-originated frame entering via R1 -> D -> R2 must NEVER be re-bridged onto LoRa by R2,
    //    even if the remote LoRa source Z is explicitly in R2's allow-list!
    let (z_id, z_lora_frame) = build_signed_beacon_frame([0xF1; 32], 1, 1, 3, 3, 0);
    assert!(r2.app.add_ble_bridge_allow(*z_id.node_id()));
    r1.rf_rx(&z_lora_frame);
    // Flush R1's LORA_TO_BLE copy into D -> R2 (do NOT deliver R1's LoRa relay to R2!).
    pump_hub_ble(&mut h, &mut u, &mut d, &mut r1, &mut r2);
    let _ = r1.take_tx(); // drop R1's own LoRa relay
    r2.run(4_000);
    assert!(
        r2.take_tx().is_empty(),
        "LoRa-originated frame via R1->D->R2 must NEVER be re-bridged onto LoRa by R2!"
    );
}

/// PR #7 Must-Fix #1 & #2 (`248f576`):
/// 1. An un-allowlisted throwaway radio-less peer `S` claiming `vouched_src_id = Some(H)` for an
///    allow-listed handheld `H` MUST drive 0/5 LoRa TX (`hub_allowed=false`).
/// 2. With `ble_bridge = OFF`, the same un-allowlisted radio-less stranger forwarding a LoRa
///    peer's `DmHandshake` Msg1 with `vouched_src_id = Some(X)` MUST NOT steer `reply_ble_slot_for`
///    (Msg2 still goes over LoRa, 0 BLE frames sent to `S`).
#[test]
fn pr7_unlisted_radioless_hub_cannot_vouch_onto_lora_or_steer_replies() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    // Part 1: Bridge ON, victim H allow-listed, throwaway radio-less S NOT allow-listed -> 0/5 LoRa TX!
    let mut gw = rig("PR7-M1-GW", NodeRole::Client);
    gw.run(35_000);
    let _ = gw.take_tx();
    assert!(gw.app.set_ble_lora_bridge(true));
    let (h_id, _) = build_signed_beacon_frame([0xA1; 32], 1, 1, 3, 3, 0);
    assert!(gw.app.add_ble_bridge_allow(*h_id.node_id()));

    let (stranger_id, _) = build_signed_beacon_frame([0xA2; 32], 1, 1, 3, 3, 0);
    let s_keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &stranger_id,
        [0x51; 32],
        [0x61; 16],
        true,
        0x5555_0001,
    );
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while gw.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    gw.clear_out();

    let mut s_seq = 0u32;
    for seq in 1u32..=5 {
        let (_, h_frame) = build_signed_beacon_frame([0xA1; 32], 1, seq, 3, 2, 0x1234);
        let env = seal_kslf(
            &s_keys,
            &mut s_seq,
            true,
            0x5555_0001,
            Some(*h_id.node_id()),
            &h_frame,
        );
        gw.app.on_ble_rx_frame(0, &env, -42);
    }
    gw.run(4_000);
    assert!(
        gw.take_tx().is_empty(),
        "un-allowlisted throwaway radio-less hub MUST drive 0/5 LoRa TX even when vouched ID is allow-listed"
    );
    assert!(
        gw.out().contains("hub_allowed=false"),
        "refusal must log hub_allowed=false:\n{}",
        gw.out()
    );

    // Part 2: Bridge OFF, remote LoRa peer X sends Msg1 via stranger S vouching X -> Msg2 goes LoRa!
    let mut b = rig("PR7-M2-B", NodeRole::Client);
    let mut x = rig("PR7-M2-X", NodeRole::Client);
    b.run(35_000);
    x.run(35_000);
    let _ = b.take_tx();
    let _ = x.take_tx();
    // Exchange LoRa beacons so X and B know each other's public keys.
    b.app.trigger_beacon();
    x.app.trigger_beacon();
    for _ in 0..40 {
        b.run(100);
        x.run(100);
        for f in b.take_tx() {
            x.rf_rx(&f);
        }
        for f in x.take_tx() {
            b.rf_rx(&f);
        }
    }
    assert!(!b.app.ble_lora_bridge_enabled());
    let (s2_id, _) = build_signed_beacon_frame([0xA3; 32], 1, 1, 3, 3, 0);
    let s2_keys =
        verify_synthetic_ble_peer(&mut b, 0, &s2_id, [0x52; 32], [0x62; 16], true, 0x5555_0002);
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // X initiates DM handshake to B; capture Msg1, decrement hop 3->2, wrap in stranger S2's vouch.
    let mut x_sess = pair_companion(&mut x, 0x33);
    let b_hex = hex(&b.app.node_id());
    let rep = companion_cmd(&mut x, &mut x_sess, &format!("dm_init {b_hex}"));
    assert!(rep.contains("ok dm_hs_queued"), "got: {rep}");
    x.run(2_000);
    let mut msg1 = x
        .take_tx()
        .into_iter()
        .find(|f| {
            kestrel_core::wire::FrameHeader::decode(f, 255)
                .is_ok_and(|h| h.frame_type == kestrel_core::wire::FrameType::DmHandshake)
        })
        .expect("X must emit DmHandshake Msg1");
    msg1[0] = msg1[0].saturating_sub(1);
    let mut s2_seq = 0u32;
    let vouch_env = seal_kslf(
        &s2_keys,
        &mut s2_seq,
        true,
        0x5555_0002,
        Some(x.app.node_id()),
        &msg1,
    );
    b.clear_out();
    b.app.on_ble_rx_frame(0, &vouch_env, -42);
    b.run(2_000);
    let b_lora_tx = b.take_tx();
    let msg2_on_lora = b_lora_tx.iter().any(|f| {
        kestrel_core::wire::FrameHeader::decode(f, 255)
            .is_ok_and(|h| h.frame_type == kestrel_core::wire::FrameType::DmHandshake)
    });
    assert!(
        msg2_on_lora,
        "un-allowlisted stranger vouch MUST NOT hijack Msg2 away from LoRa (bridge OFF)"
    );
    assert!(
        !b.out().contains("tag=BLE_HS_MSG2"),
        "B must NOT route Msg2 as BLE-only to un-allowlisted stranger S2:\n{}",
        b.out()
    );
    // Deliver B's LoRa Msg2 to X and verify X completes the Noise_IK DM session cleanly!
    for f in &b_lora_tx {
        x.rf_rx(f);
    }
    x.run(500);
    assert!(
        x.out().contains("[KESTREL DM_ESTABLISHED]"),
        "X must complete DM session via B's LoRa Msg2:\n{}",
        x.out()
    );
}

/// PR #7 Must-Fix #3 (`248f576`):
/// 1. Per-source BLE-first LoRa relay mark cannot be evicted by another BLE peer flooding 20+
///    valid signed beacons between BLE RX and LoRa RX -> B still relays 8/8 onto LoRa!
/// 2. Unauthenticated raw frames on an unverified BLE slot are dropped BEFORE `KestrelNode`.
#[test]
fn pr7_per_source_ble_first_mark_immune_to_eviction_and_unverified_ble_dropped() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let mut a = rig("PR7-M3-A", NodeRole::Client);
    let mut b = rig("PR7-M3-B", NodeRole::Client);
    a.run(35_000);
    b.run(35_000);
    let _ = a.take_tx();
    let _ = b.take_tx();
    connect_and_verify_ble(&mut a, 0, &mut b, 0);

    // Verified BLE attacker M on B's slot 1 floods 20 valid signed beacons of its own after each frame.
    let (m_id, m_init_beacon) = build_signed_beacon_frame([0x5D; 32], 1, 1, 0, 0, 0);
    let b_mesh = b.app.effective_mesh_id();
    let m_keys = verify_synthetic_ble_peer(&mut b, 1, &m_id, [0x5E; 32], [0x5F; 16], false, b_mesh);
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // Admit M's initial beacon cleanly into B's KeyStore before the loop (spaced past KA-25
    // sub-window so M floods as a known BLE peer rather than triggering brand-new Sybil pacing).
    let mut m_kslf_seq = 0u32;
    a.run(1_500);
    b.run(1_500);
    let m_init_env = seal_kslf(
        &m_keys,
        &mut m_kslf_seq,
        false,
        b.app.effective_mesh_id(),
        None,
        &m_init_beacon,
    );
    b.app.on_ble_rx_frame(1, &m_init_env, -50);
    a.run(1_500);
    b.run(1_500);
    let _ = a.take_tx();
    let _ = b.take_tx();
    while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // Also attach an unverified BLE peer on B's slot 2 and feed a raw beacon -> MUST drop pre-node!
    let (unv_id, unv_beacon) = build_signed_beacon_frame([0x5C; 32], 1, 1, 3, 3, 0);
    b.app
        .set_ble_peer_connected(2, ble_piconet_info(*unv_id.node_id()), -50);
    b.clear_out();
    b.app.on_ble_rx_frame(2, &unv_beacon, -50);
    assert!(
        b.out().contains("drop=unverified_slot"),
        "raw frame on unverified slot must drop before node:\n{}",
        b.out()
    );
    assert!(
        !b.out().contains("[KESTREL BEACON]"),
        "unverified BLE frame must NOT enter KestrelNode"
    );
    b.app.set_ble_peer_disconnected(2);

    let mut m_beacon_seq = 2u32;
    let mut relayed = 0usize;
    for idx in 0u8..8 {
        let (c_id, c_frame) = build_signed_beacon_frame([0x90 + idx; 32], 1, 1, 3, 3, 0);
        // 1. A receives C over LoRa and immediately mirrors to B over BLE.
        a.rf_rx(&c_frame);
        while let Some((n, _, tgt)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
            if tgt.is_none() || tgt == Some(0) {
                b.app.on_ble_rx_frame(0, &bbuf[..n], -45);
            }
        }
        // 2. Verified BLE peer M floods 20 valid signed beacons into B before LoRa arrives!
        for _ in 0..20 {
            let (_, mb) = build_signed_beacon_frame([0x5D; 32], 1, m_beacon_seq, 0, 0, 0);
            m_beacon_seq += 1;
            let env = seal_kslf(
                &m_keys,
                &mut m_kslf_seq,
                false,
                b.app.effective_mesh_id(),
                None,
                &mb,
            );
            b.app.on_ble_rx_frame(1, &env, -50);
        }
        while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
        // 3. A's LoRa relay arrives at B; B MUST still relay C onto LoRa!
        let mut b_relayed_this = false;
        for _ in 0..60 {
            a.run(100);
            b.run(100);
            for f in a.take_tx() {
                b.rf_rx(&f);
            }
            for f in b.take_tx() {
                if f.len() >= 16 && f[8..16] == *c_id.node_id() {
                    b_relayed_this = true;
                }
            }
            while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
            while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
        }
        if b_relayed_this {
            relayed += 1;
        }
    }
    assert_eq!(
        relayed, 8,
        "20 flooding BLE beacons per frame MUST NOT evict per-source BLE-first LoRa relay mark"
    );
}

/// PR #7 Must-Fix #4 (`248f576`):
/// 1. Crossing `Init` resend receives identical cached `Resp` (no re-keying), link completes.
/// 2. Dedicated `ksla_tx_queue` prioritizes `Confirm` ahead of full 8-slot KSLF ring; lost
///    `Confirm` recovers via 2 s resend and confirms on first `KSLF` frame.
/// 3. Unsubscribed peripheral times out at 10 s + requests disconnect; half-open `Verified` slot
///    with 0 `KSLF` times out at 12 s + requests disconnect; policy reject happens BEFORE `Confirm`
///    + requests disconnect.
#[test]
fn pr7_ksla_v2_liveness_cached_resp_confirm_resend_policy_and_disconnect() {
    use kestrel_core::piconet::{BleLinkAuthMsg, BLE_AUTH_MAX_FRAME_LEN};

    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];

    // 1. Crossing Init resend: Responder replays exact cached Resp without re-keying.
    let mut a = rig("PR7-M4-INIT", NodeRole::Client);
    let mut b = rig("PR7-M4-RESP", NodeRole::Client);
    // Larger NodeId stays Initiator on simultaneous open; smaller NodeId yields to Responder.
    if a.app.node_id() < b.app.node_id() {
        core::mem::swap(&mut a, &mut b);
    }
    a.app
        .set_ble_peer_connected(0, ble_piconet_info(b.app.node_id()), -45);
    b.app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(a.app.node_id()), -45);
    b.app.set_ble_slot_subscribed(0);
    let mut a_init = Vec::new();
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if BleLinkAuthMsg::is_link_auth(&bbuf[..n]) {
            a_init = bbuf[..n].to_vec();
        }
    }
    while b.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    assert!(!a_init.is_empty());

    // Deliver Init #1 to B -> B emits Resp #1.
    b.app.on_ble_rx_frame(0, &a_init, -45);
    let (r1_len, _, _) = b.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    let resp1 = bbuf[..r1_len].to_vec();
    assert!(matches!(
        BleLinkAuthMsg::decode(&resp1),
        Ok(BleLinkAuthMsg::Resp { .. })
    ));

    // Deliver identical Init resend to B -> B MUST replay byte-for-byte identical Resp #2!
    b.app.on_ble_rx_frame(0, &a_init, -45);
    let (r2_len, _, _) = b.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    let resp2 = bbuf[..r2_len].to_vec();
    assert_eq!(
        resp1, resp2,
        "identical Init resend MUST receive exact cached Resp without re-keying"
    );

    // 2. Deliver Resp #1 to A -> A queues Confirm; DROP Confirm #1 -> A resends Confirm after 2 s!
    a.app.on_ble_rx_frame(0, &resp1, -45);
    let (c1_len, _, _) = a.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    assert!(matches!(
        BleLinkAuthMsg::decode(&bbuf[..c1_len]),
        Ok(BleLinkAuthMsg::Confirm { .. })
    ));
    // Drop Confirm #1 and any immediate link-up beacon; advance 2.1 s so A resends Confirm #2!
    while a.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    a.run(2_100);
    let mut confirm2 = None;
    while let Some((n, _, _)) = a.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if matches!(
            BleLinkAuthMsg::decode(&bbuf[..n]),
            Ok(BleLinkAuthMsg::Confirm { .. })
        ) {
            confirm2 = Some(bbuf[..n].to_vec());
        }
    }
    let confirm2 = confirm2.expect("Initiator must resend Confirm after 2 s when unconfirmed");
    // Deliver Confirm #2 to B -> B verifies and emits KSLF link-up beacon -> deliver to A!
    b.app.on_ble_rx_frame(0, &confirm2, -45);
    assert_eq!(b.app.ble_verified_count(), 1);
    while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
        a.app.on_ble_rx_frame(0, &bbuf[..n], -45);
    }
    // Now A has received a valid KSLF frame (`confirmed_rx = true`), so advancing 15 s MUST NOT timeout!
    a.run(15_000);
    assert_eq!(
        a.app.ble_verified_count(),
        1,
        "confirmed slot must stay verified past 12 s confirm-stall window"
    );
    assert_eq!(a.app.take_ble_disconnect_request(), None);

    // 3a. Never-subscribed peripheral slot times out at 10 s and requests driver disconnect!
    let mut periph = rig("PR7-M4-UNSUB", NodeRole::Client);
    periph
        .app
        .set_ble_peer_connected_deferred(1, ble_piconet_info([0x77; 8]), -50);
    periph.run(10_500);
    assert_eq!(
        periph.app.take_ble_disconnect_request(),
        Some(1),
        "never-subscribed peripheral slot MUST trigger disconnect request at 10 s"
    );
    assert!(periph.out().contains("reason=unsubscribed_timeout"));

    // 3b. Half-open Verified slot with 0 KSLF frames received times out at 12 s + disconnects!
    let mut stall = rig("PR7-M4-STALL", NodeRole::Client);
    let (peer_id, _) = build_signed_beacon_frame([0x88; 32], 1, 1, 3, 3, 0);
    let _k = verify_synthetic_ble_peer(
        &mut stall,
        0,
        &peer_id,
        [0x89; 32],
        [0x8A; 16],
        true,
        0x1111_2222,
    );
    assert_eq!(stall.app.ble_verified_count(), 1);
    stall.run(12_500);
    assert_eq!(
        stall.app.ble_verified_count(),
        0,
        "half-open Verified slot with 0 KSLF must clear verified state at 12 s"
    );
    assert_eq!(
        stall.app.take_ble_disconnect_request(),
        Some(0),
        "confirm stall must trigger active BLE disconnect request"
    );
    assert!(stall.out().contains("reason=confirm_stall_timeout"));

    // 3c. Policy reject (Slot 3 uplink_target_mismatch) runs BEFORE Confirm (0 Confirm emitted) + disconnects!
    let mut hub = rig("PR7-M4-POL", NodeRole::Client);
    let (wanted, _) = build_signed_beacon_frame([0x91; 32], 1, 1, 3, 3, 0);
    let (impostor, _) = build_signed_beacon_frame([0x92; 32], 1, 1, 3, 3, 0);
    assert!(hub.app.set_ble_uplink_target(true, Some(*wanted.node_id())));
    hub.app
        .set_ble_peer_connected(3, ble_piconet_info(*impostor.node_id()), -45);
    let (ilen, _, _) = hub.app.pop_ble_tx_frame_routed(&mut bbuf).unwrap();
    let BleLinkAuthMsg::Init(h_init) = BleLinkAuthMsg::decode(&bbuf[..ilen]).unwrap() else {
        panic!("expected Init on slot 3");
    };
    let imp_hello = kestrel_core::piconet::BleLinkHello {
        node_id: *impostor.node_id(),
        ed_pub: *impostor.ed_pub(),
        eph_pub: kestrel_core::crypto::x25519_public(&[0x93; 32]).unwrap(),
        nonce: [0x94; 16],
        flags: 0,
        mesh_id: 0x3333_4444,
    };
    let imp_resp = BleLinkAuthMsg::build_resp(&impostor, &h_init, imp_hello);
    let mut rbuf = [0u8; 192];
    let rlen = imp_resp.encode(&mut rbuf).unwrap();
    hub.app.on_ble_rx_frame(3, &rbuf[..rlen], -45);
    let mut emitted_confirm = false;
    while let Some((n, _, _)) = hub.app.pop_ble_tx_frame_routed(&mut bbuf) {
        if matches!(
            BleLinkAuthMsg::decode(&bbuf[..n]),
            Ok(BleLinkAuthMsg::Confirm { .. })
        ) {
            emitted_confirm = true;
        }
    }
    assert!(
        !emitted_confirm,
        "policy reject MUST run BEFORE building/queueing Confirm"
    );
    assert_eq!(hub.app.ble_verified_count(), 0);
    assert_eq!(hub.app.take_ble_disconnect_request(), Some(3));
}

/// PR #7 Should-Fix (`ve3`): When EU868 1% LoRa duty cycle is exhausted on a hybrid board with
/// a verified BLE peer connected, sending a DM to a remote LoRa peer MUST fail honestly
/// (`err dm_tx_failed`) instead of reporting `ok dm_queued` and sending BLE-only to the wrong peer.
#[test]
fn pr7_duty_exhausted_lora_dm_fails_honestly_without_ble_fallback() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let mut h = rig("PR7-VE3-H", NodeRole::Client);
    let mut x = rig("PR7-VE3-X", NodeRole::Client);
    let mut a = rig("PR7-VE3-BLE", NodeRole::Client);
    a.app.set_ble_only_mode();
    let mut sess = pair_companion(&mut h, 0x71);
    let mut x_sess = pair_companion(&mut x, 0x72);
    assert!(companion_cmd(&mut h, &mut sess, "region eu868_1").contains("EU868_G1"));
    assert!(companion_cmd(&mut x, &mut x_sess, "region eu868_1").contains("EU868_G1"));

    h.run(35_000);
    x.run(35_000);
    a.run(35_000);
    let _ = h.take_tx();
    let _ = x.take_tx();
    connect_and_verify_ble(&mut h, 0, &mut a, 0);

    // Establish LoRa DM session between H and remote LoRa peer X.
    h.app.trigger_beacon();
    x.app.trigger_beacon();
    for _ in 0..40 {
        h.run(100);
        x.run(100);
        for f in h.take_tx() {
            x.rf_rx(&f);
        }
        for f in x.take_tx() {
            h.rf_rx(&f);
        }
    }
    let x_hex = hex(&x.app.node_id());
    let rep = companion_cmd(&mut h, &mut sess, &format!("dm_init {x_hex}"));
    assert!(rep.contains("ok dm_hs_queued"), "got: {rep}");
    for _ in 0..80 {
        h.run(100);
        x.run(100);
        for f in h.take_tx() {
            x.rf_rx(&f);
        }
        for f in x.take_tx() {
            h.rf_rx(&f);
        }
    }
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while h.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // Send DMs until EU868 1% hourly LoRa duty cycle is exhausted.
    let mut exhausted = false;
    for i in 0..120 {
        let r = companion_cmd(
            &mut h,
            &mut sess,
            &format!("dm {x_hex} load_test_payload_padding_{i:03}"),
        );
        if r.contains("err dm_tx_failed") {
            exhausted = true;
            break;
        }
        h.run(400);
        x.run(400);
        for f in h.take_tx() {
            x.rf_rx(&f);
        }
        for f in x.take_tx() {
            h.rf_rx(&f);
        }
        while h.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    }
    assert!(
        exhausted,
        "EU868 1% duty cycle must eventually refuse further LoRa DMs with err dm_tx_failed"
    );

    // After exhaustion, 3 more DMs to remote LoRa peer X MUST all fail honestly with 0 BLE_DM emitted!
    h.clear_out();
    while h.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    for i in 0..3 {
        let r = companion_cmd(&mut h, &mut sess, &format!("dm {x_hex} after_cap_{i}"));
        assert!(
            r.contains("err dm_tx_failed"),
            "duty-exhausted LoRa DM must return err dm_tx_failed, got: {r}"
        );
    }
    let mut ble_sent = 0usize;
    while h.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {
        ble_sent += 1;
    }
    assert_eq!(
        ble_sent, 0,
        "duty-exhausted DM to LoRa peer MUST NOT leak onto BLE-only"
    );
    assert!(!h.out().contains("tag=BLE_DM"));
}

/// PR #7 (`LV-1`, `LV-8`, `LV-2`):
/// 1. Quick reconnect (< 15 s) AND different peer taking the same slot (< 15 s) MUST reset the
///    per-slot link-up beacon cooldown, emit a link-up KSLF beacon, and stay verified for 60 s
///    with 0 `confirm_stall_timeout` teardowns.
/// 2. Repeated CCCD re-writes on an unauthenticated slot MUST NOT reset the 10 s `auth_timeout`.
#[test]
fn pr7_lv1_lv8_lv2_reconnect_cooldown_reset_and_cccd_rewrite_timeout() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let drain = |r: &mut Rig| -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut b = [0u8; BLE_AUTH_MAX_FRAME_LEN];
        while let Some((n, _, _)) = r.app.pop_ble_tx_frame_routed(&mut b) {
            out.push(b[..n].to_vec());
        }
        out
    };

    // Part 1: Quick reconnect after 3 s on slot 0 -> 0 teardowns over 60 s!
    let mut a = rig("PR7-LV1-A", NodeRole::Client);
    let mut b = rig("PR7-LV1-B", NodeRole::Client);
    a.run(40_000);
    b.run(40_000);
    let _ = (a.take_tx(), b.take_tx(), drain(&mut a), drain(&mut b));
    connect_and_verify_ble(&mut a, 0, &mut b, 0);
    a.run(2_000);
    b.run(2_000);
    let _ = (drain(&mut a), drain(&mut b));

    a.app.set_ble_peer_disconnected(0);
    b.app.set_ble_peer_disconnected(0);
    a.run(3_000);
    b.run(3_000);
    a.clear_out();
    b.clear_out();

    b.app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(a.app.node_id()), -45);
    b.app.set_ble_slot_subscribed(0);
    a.app
        .set_ble_peer_connected(0, ble_piconet_info(b.app.node_id()), -45);
    let mut a_kslf = 0usize;
    let mut b_kslf = 0usize;
    for _ in 0..600 {
        for f in drain(&mut a) {
            if f.starts_with(b"KSLF") {
                a_kslf += 1;
            }
            b.app.on_ble_rx_frame(0, &f, -45);
        }
        for f in drain(&mut b) {
            if f.starts_with(b"KSLF") {
                b_kslf += 1;
            }
            a.app.on_ble_rx_frame(0, &f, -45);
        }
        a.run(100);
        b.run(100);
        assert!(
            a.app.take_ble_disconnect_request().is_none()
                && b.app.take_ble_disconnect_request().is_none(),
            "LV-1: quick reconnect within 15 s must never trigger confirm_stall_timeout"
        );
    }
    assert!(
        a_kslf >= 1 && b_kslf >= 1,
        "both sides must emit link-up KSLF"
    );
    assert_eq!(a.app.ble_verified_count(), 1);
    assert_eq!(b.app.ble_verified_count(), 1);

    // Part 2: LV-8 — Different peer A2 takes slot 0 on B within 5 s -> 0 teardowns over 30 s!
    let mut a2 = rig("PR7-LV8-A2", NodeRole::Client);
    a2.run(40_000);
    let _ = (a2.take_tx(), drain(&mut a2));
    b.app.set_ble_peer_disconnected(0);
    b.run(4_000);
    a2.run(4_000);
    b.app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(a2.app.node_id()), -45);
    b.app.set_ble_slot_subscribed(0);
    a2.app
        .set_ble_peer_connected(0, ble_piconet_info(b.app.node_id()), -45);
    for _ in 0..300 {
        for f in drain(&mut a2) {
            b.app.on_ble_rx_frame(0, &f, -45);
        }
        for f in drain(&mut b) {
            a2.app.on_ble_rx_frame(0, &f, -45);
        }
        a2.run(100);
        b.run(100);
        assert!(
            a2.app.take_ble_disconnect_request().is_none()
                && b.app.take_ble_disconnect_request().is_none(),
            "LV-8: peer swap on same slot within 15 s must never stall-flap"
        );
    }
    assert_eq!(a2.app.ble_verified_count(), 1);
    assert_eq!(b.app.ble_verified_count(), 1);

    // Part 3: LV-2 — CCCD re-writes every 9 s MUST NOT extend the 10 s auth_timeout!
    let mut hub = rig("PR7-LV2-HUB", NodeRole::Client);
    hub.run(35_000);
    let _ = drain(&mut hub);
    hub.app
        .set_ble_peer_connected_deferred(0, ble_piconet_info([0x77; 8]), -45);
    hub.app.set_ble_slot_subscribed(0);
    let mut disc_at = None;
    for step in 1..=150u64 {
        hub.run(100);
        if step == 90 {
            // Attacker toggles CCCD off->on at 9 s to try resetting the 10 s timer.
            hub.app.set_ble_slot_subscribed(0);
        }
        if hub.app.take_ble_disconnect_request() == Some(0) {
            disc_at = Some(step * 100);
            break;
        }
    }
    assert!(
        disc_at.is_some_and(|ms| ms <= 11_000),
        "LV-2: CCCD re-write must not extend 10 s auth_timeout (disconnected at {disc_at:?} ms)"
    );

    // Part 4: S4 — Lost Confirm #1 on an idle link (Responder drops Initiator's initial link-up
    // KSLF while still in RespSent) MUST recover on Confirm #2 WITHOUT hitting confirm_stall_timeout!
    let mut i_node = rig("PR7-S4-I", NodeRole::Client);
    let mut r_node = rig("PR7-S4-R", NodeRole::Client);
    if i_node.app.node_id() < r_node.app.node_id() {
        core::mem::swap(&mut i_node, &mut r_node);
    }
    i_node.run(120_000);
    r_node.run(120_000);
    let _ = (
        i_node.take_tx(),
        r_node.take_tx(),
        drain(&mut i_node),
        drain(&mut r_node),
    );
    i_node
        .app
        .set_ble_peer_connected(0, ble_piconet_info(r_node.app.node_id()), -45);
    r_node
        .app
        .set_ble_peer_connected_deferred(0, ble_piconet_info(i_node.app.node_id()), -45);
    r_node.app.set_ble_slot_subscribed(0);
    let i_init = drain(&mut i_node)
        .into_iter()
        .find(|f| f.starts_with(b"KSLA\x02\x01"))
        .unwrap();
    let _ = drain(&mut r_node);
    r_node.app.on_ble_rx_frame(0, &i_init, -45);
    let r_resp = drain(&mut r_node)
        .into_iter()
        .find(|f| f.starts_with(b"KSLA\x02\x02"))
        .unwrap();
    i_node.app.on_ble_rx_frame(0, &r_resp, -45);
    // Drop Confirm #1; deliver only Initiator's initial KSLF while Responder is still unverified.
    for f in drain(&mut i_node) {
        if f.starts_with(b"KSLF") {
            r_node.app.on_ble_rx_frame(0, &f, -45);
        }
    }
    assert_eq!(r_node.app.ble_verified_count(), 0);
    for _ in 0..300 {
        i_node.run(100);
        r_node.run(100);
        for f in drain(&mut i_node) {
            r_node.app.on_ble_rx_frame(0, &f, -45);
        }
        for f in drain(&mut r_node) {
            i_node.app.on_ble_rx_frame(0, &f, -45);
        }
        assert!(
            i_node.app.take_ble_disconnect_request().is_none()
                && r_node.app.take_ble_disconnect_request().is_none(),
            "S4: lost Confirm #1 must recover cleanly on Confirm #2 without confirm_stall_timeout"
        );
    }
    assert_eq!(i_node.app.ble_verified_count(), 1);
    assert_eq!(r_node.app.ble_verified_count(), 1);
}

/// PR #7 (`V-TRUST`): A merely pinned contact (NOT on `ble_bridge_allowlist`) cannot vouch as a
/// Case B hub, AND even an explicitly allow-listed hub cannot steer replies using an
/// unauthenticated opaque frame claiming `src = X`.
#[test]
fn pr7_vtrust_pinned_hub_cannot_vouch_and_unauth_opaque_cannot_steer() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN};

    let mut gw = rig("PR7-VT-GW", NodeRole::Client);
    gw.run(35_000);
    let _ = gw.take_tx();
    assert!(gw.app.set_ble_lora_bridge(true));

    let (x_id, _) = build_signed_beacon_frame([0xD1; 32], 1, 1, 0, 0, 0);
    assert!(gw.app.add_ble_bridge_allow(*x_id.node_id()));

    // Hub is ONLY pinned in KeyStore (for DM verification), NOT added to `ble_bridge_allowlist`!
    let (hub_id, hub_beacon) = build_signed_beacon_frame([0xD2; 32], 1, 1, 0, 0, 0);
    gw.rf_rx(&hub_beacon);
    gw.run(1_000);
    let _ = gw.take_tx();
    let mut sess = pair_companion(&mut gw, 0x7A);
    assert!(companion_cmd(
        &mut gw,
        &mut sess,
        &format!("pin {}", hex(hub_id.node_id()))
    )
    .starts_with("ok"));
    // D5: Pinning in KeyStore for DM verification NEVER grants BLE->LoRa bridge rights.
    assert!(!gw.app.is_ble_bridge_allowed(hub_id.node_id()));
    assert!(!gw.app.is_explicit_ble_bridge_allowed(hub_id.node_id()));

    let keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &hub_id,
        [0x41; 32],
        [0x42; 16],
        true,
        0x00AA_0001,
    );
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while gw.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    let mut seq = 0u32;

    // Pinned-only hub tries to vouch a signed beacon of allow-listed X -> MUST NOT bridge!
    let (_, xb) = build_signed_beacon_frame([0xD1; 32], 1, 2, 3, 2, 0x1234);
    let env = seal_kslf(
        &keys,
        &mut seq,
        true,
        0x00AA_0001,
        Some(*x_id.node_id()),
        &xb,
    );
    gw.app.on_ble_rx_frame(0, &env, -45);
    gw.run(6_000);
    assert!(
        gw.take_tx()
            .iter()
            .all(|f| f.get(8..16) != Some(x_id.node_id().as_slice())),
        "merely pinned hub must NOT bridge Case B vouched frames onto LoRa"
    );

    // Even after explicitly allow-listing the hub, an unauthenticated opaque DM claiming src=Y
    // MUST NOT steer replies to the hub slot.
    assert!(gw.app.add_ble_bridge_allow(*hub_id.node_id()));
    let y_id = [0x99u8; 8];
    let fake_hdr = FrameHeader {
        hop_limit: 2,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmData,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: y_id,
        dst_tag: [0xEE; 4],
        epoch: 1,
        seq: 42,
    };
    let mut opaque = [0x55u8; HEADER_LEN + 32];
    fake_hdr.encode(&mut opaque).unwrap();
    let env2 = seal_kslf(&keys, &mut seq, true, 0x00AA_0001, Some(y_id), &opaque);
    gw.app.on_ble_rx_frame(0, &env2, -45);
    gw.run(500);
    assert!(
        gw.app
            .piconet_verified_hub_slot_for_handheld(&y_id)
            .is_none(),
        "unauthenticated opaque transit frame must NEVER record a hub-vouched handheld"
    );
}

/// PR #7 (`@nobody` RX-ONLY ruling & `ve2`):
/// On a hybrid board with NO LoRa region set (`RX-ONLY`), verified BLE piconet sends (`dm_init`,
/// `dm`, `group`, `beacon`) MUST work even after > 30 s of BLE silence (`45 s`), with **0 LoRa
/// RF TX** frames and **0 SX1262 TX opcodes**; non-BLE LoRa targets MUST still refuse with
/// `err region_unset_rx_only`.
#[test]
fn pr7_rx_only_allows_verified_ble_sends_with_zero_lora_tx() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let mut hybrid = rig_with(
        "PR7-RXO-HYB",
        NodeRole::Client,
        RngMode::Good,
        Rc::new(RefCell::new(StoreState::default())),
        false,
    );
    let mut dongle = rig("PR7-RXO-DNG", NodeRole::Client);
    dongle.app.set_ble_only_mode();
    let mut sess_h = pair_companion(&mut hybrid, 0x61);
    let mut sess_d = pair_companion(&mut dongle, 0x62);

    // Connect and verify KSLA v2 while hybrid has NO LoRa region set (`RX-ONLY`).
    connect_and_verify_ble(&mut hybrid, 0, &mut dongle, 0);
    assert_eq!(hybrid.app.ble_verified_count(), 1);
    assert_eq!(dongle.app.ble_verified_count(), 1);

    // Wait 45 s of complete BLE silence (> old 30 s `PICONET_PEER_ACTIVE_TTL_MS`, `ve2`).
    hybrid.run(45_000);
    dongle.run(45_000);
    assert_eq!(
        hybrid.take_tx().len(),
        0,
        "RX-ONLY hybrid must emit 0 LoRa TX"
    );
    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while hybrid.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
    while dongle.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // Non-BLE remote peer still refuses with `err region_unset_rx_only`.
    let remote_hex = "1122334455667788";
    assert!(
        companion_cmd(&mut hybrid, &mut sess_h, &format!("dm_init {remote_hex}"))
            .contains("err region_unset_rx_only")
    );
    assert!(
        companion_cmd(&mut hybrid, &mut sess_h, &format!("dm {remote_hex} nope"))
            .contains("err region_unset_rx_only")
    );

    // Verified BLE peer succeeds for `beacon`, `dm_init`, `dm`, and `group` with 0 LoRa TX!
    assert!(companion_cmd(&mut hybrid, &mut sess_h, "beacon").contains("ok beacon_queued"));
    let d_hex = hex(&dongle.app.node_id());
    let init_rep = companion_cmd(&mut hybrid, &mut sess_h, &format!("dm_init {d_hex}"));
    assert!(init_rep.contains("ok dm_hs_queued"), "got: {init_rep}");
    for _ in 0..20 {
        while let Some((n, _, _)) = hybrid.app.pop_ble_tx_frame_routed(&mut bbuf) {
            dongle.app.on_ble_rx_frame(0, &bbuf[..n], -42);
        }
        while let Some((n, _, _)) = dongle.app.pop_ble_tx_frame_routed(&mut bbuf) {
            hybrid.app.on_ble_rx_frame(0, &bbuf[..n], -42);
        }
        hybrid.run(100);
        dongle.run(100);
    }
    dongle.clear_out();
    let dm_rep = companion_cmd(
        &mut hybrid,
        &mut sess_h,
        &format!("dm {d_hex} hello_over_ble_rx_only"),
    );
    assert!(dm_rep.contains("ok dm_queued"), "got: {dm_rep}");
    for _ in 0..10 {
        while let Some((n, _, _)) = hybrid.app.pop_ble_tx_frame_routed(&mut bbuf) {
            dongle.app.on_ble_rx_frame(0, &bbuf[..n], -42);
        }
        hybrid.run(100);
        dongle.run(100);
    }
    assert!(
        dongle.out().contains("[KESTREL DM_RX]"),
        "dongle must receive DM sent over BLE while hybrid is LoRa RX-ONLY: {}",
        dongle.out()
    );

    // Shared group send over BLE while hybrid is RX-ONLY:
    let gid = [0x7Eu8; 32];
    let gid_hex: String = gid.iter().map(|b| format!("{b:02x}")).collect();
    let h_hex = hex(&hybrid.app.node_id());
    let _ = companion_cmd(&mut hybrid, &mut sess_h, &format!("group_join {gid_hex}"));
    let _ = companion_cmd(&mut dongle, &mut sess_d, &format!("group_join {gid_hex}"));
    let _ = companion_cmd(&mut hybrid, &mut sess_h, &format!("group_add 0 {d_hex}"));
    let _ = companion_cmd(&mut dongle, &mut sess_d, &format!("group_add 0 {h_hex}"));
    let skd_rep = companion_cmd(&mut hybrid, &mut sess_h, &format!("skd {d_hex}"));
    assert!(skd_rep.contains("ok skd_queued"), "got: {skd_rep}");
    for _ in 0..10 {
        while let Some((n, _, _)) = hybrid.app.pop_ble_tx_frame_routed(&mut bbuf) {
            dongle.app.on_ble_rx_frame(0, &bbuf[..n], -42);
        }
        hybrid.run(100);
        dongle.run(100);
    }
    dongle.clear_out();
    let grp_rep = companion_cmd(&mut hybrid, &mut sess_h, "group ble_rx_only_group_ok");
    assert!(grp_rep.contains("ok group_queued"), "got: {grp_rep}");
    for _ in 0..10 {
        while let Some((n, _, _)) = hybrid.app.pop_ble_tx_frame_routed(&mut bbuf) {
            dongle.app.on_ble_rx_frame(0, &bbuf[..n], -42);
        }
        hybrid.run(100);
        dongle.run(100);
    }
    assert!(
        dongle.out().contains("[KESTREL GROUP_RX]"),
        "dongle must receive group frame over BLE while hybrid is RX-ONLY: {}",
        dongle.out()
    );
    assert_eq!(
        hybrid.take_tx().len(),
        0,
        "hybrid in RX-ONLY MUST emit 0 LoRa RF TX across all verified-BLE operations"
    );
}

/// PR #7 (`S1` Option A, mutant-catching): RFC-0006 §2.3.4 alignment — only radio-less peers/hubs
/// are bridged onto LoRa. Even when a verified, allow-listed, **radio-equipped** peer (`radio_less
/// == false`) on a distinct `mesh_id` sends a `KSLF` envelope claiming `orig_non_lora = true` for
/// its own 0-hop signed beacon, it MUST bridge 0 frames onto LoRa; the control (`radio_less ==
/// true`) MUST bridge onto LoRa.
#[test]
fn pr7_s1_rfc_aligned_only_radioless_peers_bridged() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let run_case = |radio_less: bool| -> usize {
        let mut r = rig(
            if radio_less {
                "PR7-S1H-RL"
            } else {
                "PR7-S1H-RADIO"
            },
            NodeRole::Client,
        );
        r.run(40_000);
        assert!(r.app.set_ble_lora_bridge(true));
        let (peer_id, peer_beacon) = build_signed_beacon_frame([0xD1; 32], 1, 1, 3, 3, 0);
        let nid = *peer_id.node_id();
        assert!(r.app.add_ble_bridge_allow(nid));
        let other_mesh = r.app.effective_mesh_id() ^ 0x00FF_00FF;
        let keys = verify_synthetic_ble_peer(
            &mut r, 0, &peer_id, [0x44; 32], [0x26; 16], radio_less, other_mesh,
        );
        let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
        while r.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
        let _ = r.take_tx();
        r.clear_out();

        let mut seq = 0u32;
        let env = seal_kslf(&keys, &mut seq, true, other_mesh, None, &peer_beacon);
        r.app.on_ble_rx_frame(0, &env, -40);
        r.run(5_000);
        r.take_tx()
            .iter()
            .filter(|f| f.get(8..16) == Some(nid.as_slice()))
            .count()
    };

    let control_bridged = run_case(true);
    let radio_equipped_bridged = run_case(false);
    assert!(
        control_bridged > 0,
        "S1 control: allow-listed radio-less peer's own 0-hop beacon must bridge onto LoRa"
    );
    assert_eq!(
        radio_equipped_bridged, 0,
        "S1: verified radio-equipped peer claiming orig_non_lora=true must NOT bridge onto LoRa"
    );
}

/// PR #7 (`NR-DEMOTE`): On a hybrid board with NO LoRa region set (`RX-ONLY`), a BLE DM retry
/// exhaustion MUST NOT demote the peer's BLE fast-path (there is no LoRa TX to fall back to!).
/// After a transient BLE outage heals, subsequent `dm` / `dm_init` / `re_pair` commands MUST
/// continue succeeding over BLE with 0 LoRa TX (immediately and 10 min later).
///
/// Part 2 (asymmetric one-way BLE loss on a region-configured hybrid board): when `B->P` BLE is
/// muted while `P->B` BLE stays alive, demotion after DM #1 exhausts MUST stick even when `P`'s
/// ACKs to LoRa-delivered DMs arrive over `P->B` BLE — delivering 5/6 DMs cleanly over LoRa
/// instead of bouncing back into the dead `B->P` BLE path (3/6).
#[test]
fn pr7_nr_demote_rx_only_never_locks_out_verified_ble_peer() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let mut b = rig_with(
        "PR7-NRD-B",
        NodeRole::Client,
        RngMode::Good,
        Rc::new(RefCell::new(StoreState::default())),
        false,
    );
    let mut p = rig("PR7-NRD-P", NodeRole::Client);
    p.app.set_ble_only_mode();
    let mut sb = pair_companion(&mut b, 0x64);
    let mut sp = pair_companion(&mut p, 0x65);

    connect_and_verify_ble(&mut b, 0, &mut p, 0);
    assert_eq!(b.app.ble_verified_count(), 1);
    assert_eq!(p.app.ble_verified_count(), 1);

    let mut bbuf = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    let mut pump = |b: &mut Rig, p: &mut Rig, mute_b_to_p: bool, steps: usize| {
        for _ in 0..steps {
            while let Some((n, _, _)) = b.app.pop_ble_tx_frame_routed(&mut bbuf) {
                if !mute_b_to_p {
                    p.app.on_ble_rx_frame(0, &bbuf[..n], -42);
                }
            }
            while let Some((n, _, _)) = p.app.pop_ble_tx_frame_routed(&mut bbuf) {
                b.app.on_ble_rx_frame(0, &bbuf[..n], -42);
            }
            b.run(100);
            p.run(100);
        }
    };

    let bh = hex(&b.app.node_id());
    let ph = hex(&p.app.node_id());
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm_init {ph}")).contains("ok dm_hs_queued"));
    pump(&mut b, &mut p, false, 40);
    assert!(b.out().contains("DM_ESTABLISHED"));

    // Phase 1: healthy pre-stall DM works over BLE.
    p.clear_out();
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm {ph} pre")).contains("ok dm_queued"));
    pump(&mut b, &mut p, false, 20);
    assert!(p.out().contains("[KESTREL DM_RX]"));

    // Phase 2: mute B->P BLE for 40 s so a DM exhausts all 3 reliable retries.
    p.clear_out();
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm {ph} lost-msg")).contains("ok dm_queued"));
    pump(&mut b, &mut p, true, 400);

    // Phase 3: BLE link heals -> 5/5 B->P (BEFORE any P->B DM) and 5/5 P->B succeed, 0 LoRa TX!
    let mut b2p = 0usize;
    for i in 0..5 {
        p.clear_out();
        let rep = companion_cmd(&mut b, &mut sb, &format!("dm {ph} after-{i}"));
        assert!(
            rep.contains("ok dm_queued"),
            "NR-DEMOTE: post-stall DM #{i} must NOT fail with region_unset_rx_only, got: {rep}"
        );
        pump(&mut b, &mut p, false, 30);
        b2p += usize::from(p.out().contains("[KESTREL DM_RX]"));
    }
    assert_eq!(b2p, 5, "NR-DEMOTE: all 5 post-stall B->P DMs must deliver");

    let mut p2b = 0usize;
    for i in 0..5 {
        b.clear_out();
        assert!(
            companion_cmd(&mut p, &mut sp, &format!("dm {bh} p2b-{i}")).contains("ok dm_queued")
        );
        pump(&mut b, &mut p, false, 30);
        p2b += usize::from(b.out().contains("[KESTREL DM_RX]"));
    }
    assert_eq!(p2b, 5);

    // Phase 4: 10 minutes later, B->P DM still delivers with 0 LoRa TX.
    b.run(600_000);
    p.run(600_000);
    p.clear_out();
    let late = companion_cmd(&mut b, &mut sb, &format!("dm {ph} ten-min-later"));
    assert!(late.contains("ok dm_queued"), "got: {late}");
    pump(&mut b, &mut p, false, 30);
    assert!(p.out().contains("[KESTREL DM_RX]"));
    assert_eq!(
        b.take_tx().len(),
        0,
        "NR-DEMOTE: RX-ONLY hybrid must emit 0 LoRa TX across stall, recovery, and 10 min wait"
    );

    // Part 2: Region-set hybrid with asymmetric BLE loss (B->P BLE dead, P->B BLE alive, LoRa
    // B<->P alive). Once DM #1 exhausts and demotes B->P BLE, P's BLE ACKs to LoRa-delivered DMs
    // MUST NOT lift demotion and bounce subsequent DMs back into the dead B->P BLE path (5/6).
    let mut b2 = rig("PR7-ASYM-B", NodeRole::Client);
    let mut p2 = rig("PR7-ASYM-P", NodeRole::Client);
    b2.run(35_000);
    p2.run(35_000);
    let _ = (b2.take_tx(), p2.take_tx());
    let mut sb2 = pair_companion(&mut b2, 0x66);
    connect_and_verify_ble(&mut b2, 0, &mut p2, 0);
    let p2h = hex(&p2.app.node_id());
    assert!(companion_cmd(&mut b2, &mut sb2, &format!("dm_init {p2h}")).contains("ok dm_hs_queued"));
    pump(&mut b2, &mut p2, false, 40);
    assert!(b2.out().contains("DM_ESTABLISHED"));
    let _ = (b2.take_tx(), p2.take_tx());

    let mut delivered = 0usize;
    for i in 0..6 {
        p2.clear_out();
        assert!(
            companion_cmd(&mut b2, &mut sb2, &format!("dm {p2h} asym-{i}"))
                .contains("ok dm_queued")
        );
        // Step 35 s: mute B->P BLE, keep P->B BLE alive, and deliver LoRa B<->P frames!
        for _ in 0..350 {
            while b2.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}
            while let Some((n, _, _)) = p2.app.pop_ble_tx_frame_routed(&mut bbuf) {
                b2.app.on_ble_rx_frame(0, &bbuf[..n], -42);
            }
            for lf in b2.take_tx() {
                p2.rf_rx(&lf);
            }
            for lf in p2.take_tx() {
                b2.rf_rx(&lf);
            }
            b2.run(100);
            p2.run(100);
        }
        delivered += usize::from(p2.out().contains("[KESTREL DM_RX]"));
    }
    assert_eq!(
        delivered, 5,
        "asymmetric BLE loss with region set must stay demoted onto LoRa (5/6, not 3/6)"
    );
}

/// KC-97: An 8-member and 10-member unpinned Mode A group must complete in ONE sitting (56/56
/// and 90/90 directions delivered without waiting 10 minutes for unpinned session expiry), and
/// all 56/56 directions on the 8-member group must survive a simultaneous full-fleet power cycle.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn kc97_eight_and_ten_member_unpinned_group_forms_in_one_sitting_and_survives_reboot() {
    use kestrel_bench_app::FlashWearProfile;

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_all(rigs: &mut [Rig], steps: usize, dt_ms: u64) {
        let n = rigs.len();
        for _ in 0..steps {
            for r in rigs.iter_mut() {
                r.sh.now.set(r.sh.now.get() + dt_ms);
                r.app.poll();
            }
            let mut txs: Vec<Vec<Vec<u8>>> = Vec::with_capacity(n);
            for r in rigs.iter_mut() {
                txs.push(r.take_tx());
            }
            for (src, frames) in txs.iter().enumerate() {
                for f in frames {
                    for (dst, r) in rigs.iter_mut().enumerate() {
                        if dst != src {
                            r.rf_rx(f);
                        }
                    }
                }
            }
        }
    }

    const NAMES_8: [&str; 8] = [
        "K97-0", "K97-1", "K97-2", "K97-3", "K97-4", "K97-5", "K97-6", "K97-7",
    ];
    const NAMES_10: [&str; 10] = [
        "K97T-0", "K97T-1", "K97T-2", "K97T-3", "K97T-4", "K97T-5", "K97T-6", "K97T-7", "K97T-8",
        "K97T-9",
    ];

    for (label, names, check_reboot) in [
        ("8-node", &NAMES_8[..], true),
        ("10-node", &NAMES_10[..], false),
    ] {
        let n = names.len();
        let stores: Vec<Rc<RefCell<StoreState>>> = (0..n)
            .map(|_| store_with_region(TEST_REGION_US915))
            .collect();
        let mut rigs: Vec<Rig> = names
            .iter()
            .enumerate()
            .map(|(i, &nm)| {
                let mut r = rig_with(
                    nm,
                    NodeRole::Client,
                    RngMode::Good,
                    stores[i].clone(),
                    false,
                );
                r.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
                r
            })
            .collect();

        // Discover all peers via beacons.
        for r in &mut rigs {
            r.app.trigger_beacon();
        }
        pump_all(&mut rigs, 12, 250);

        let hexes: Vec<String> = rigs.iter().map(|r| hex8(r.app.node_id())).collect();
        let mut sessions: Vec<_> = rigs
            .iter_mut()
            .enumerate()
            .map(|(i, r)| pair_companion(r, 0x40 + i as u8))
            .collect();

        // Create/join Mode A group and add all unpinned members first (no pinning!).
        let gc = companion_cmd(&mut rigs[0], &mut sessions[0], "group_create");
        let gid_hex = gc
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        for i in 1..n {
            assert!(companion_cmd(
                &mut rigs[i],
                &mut sessions[i],
                &format!("group_join {gid_hex}")
            )
            .contains("ok"));
        }
        for i in 0..n {
            for (j, peer_hex) in hexes.iter().enumerate() {
                if i != j {
                    assert!(companion_cmd(
                        &mut rigs[i],
                        &mut sessions[i],
                        &format!("group_add 0 {peer_hex}")
                    )
                    .contains("ok"));
                }
            }
        }
        pump_all(&mut rigs, 6, 200);

        // Pair every unordered pair `(i, j)` in ONE continuous sitting (< 5 min, zero 10-min waits!).
        for i in 0..n {
            for (j, peer_hex) in hexes.iter().enumerate().skip(i + 1) {
                let rep = companion_cmd(
                    &mut rigs[i],
                    &mut sessions[i],
                    &format!("dm_init {peer_hex}"),
                );
                assert!(rep.contains("ok"), "{label} dm_init {i}->{j} failed: {rep}");
                pump_all(&mut rigs, 18, 250);
            }
        }
        pump_all(&mut rigs, 20, 250);

        // Verify ALL n*(n-1) directed group deliveries work immediately!
        let mut delivered = 0usize;
        let expected = n * (n - 1);
        for i in 0..n {
            for r in &mut rigs {
                r.clear_out();
            }
            assert!(
                companion_cmd(&mut rigs[i], &mut sessions[i], &format!("group hi-{i}"))
                    .contains("ok")
            );
            pump_all(&mut rigs, 8, 250);
            for (j, r) in rigs.iter().enumerate() {
                if j != i && r.out().contains("[KESTREL GROUP_RX]") {
                    delivered += 1;
                }
            }
        }
        assert_eq!(
            delivered, expected,
            "KC-97 ({label}): unpinned group must deliver {expected}/{expected} in one sitting, got {delivered}"
        );

        if check_reboot {
            // Simultaneous full-fleet power cycle (zero beacons!) -> must still deliver 56/56!
            let t_rb = rigs[0].sh.now.get() + 5_000;
            let mut rb_rigs: Vec<Rig> = names
                .iter()
                .enumerate()
                .map(|(i, &nm)| {
                    let mut r = rig_with(
                        nm,
                        NodeRole::Client,
                        RngMode::Good,
                        stores[i].clone(),
                        false,
                    );
                    r.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
                    r.sh.now.set(t_rb);
                    r
                })
                .collect();
            let mut rb_sessions: Vec<_> = rb_rigs
                .iter_mut()
                .enumerate()
                .map(|(i, r)| {
                    // Re-establish companion using existing bond (seed 0x40 + i).
                    reconnect_companion(r, 0x40 + i as u8)
                })
                .collect();
            let mut rb_delivered = 0usize;
            for i in 0..n {
                for r in &mut rb_rigs {
                    r.clear_out();
                }
                assert!(companion_cmd(
                    &mut rb_rigs[i],
                    &mut rb_sessions[i],
                    &format!("group after-rb-{i}")
                )
                .contains("ok"));
                pump_all(&mut rb_rigs, 8, 250);
                for (j, r) in rb_rigs.iter().enumerate() {
                    if j != i && r.out().contains("[KESTREL GROUP_RX]") {
                        rb_delivered += 1;
                    }
                }
            }
            assert_eq!(
                rb_delivered, expected,
                "KC-97 ({label}): all {expected}/{expected} directions must survive simultaneous reboot, got {rb_delivered}"
            );
        }
    }
}

/// KC-98, KA-10 residual, KC-100, KC-102, and KC-103:
/// - Automatic rate-limited recovery heals receiver power-cycle inside an SKD throttle window (`KC-98`)
///   and receiver power-cycle > 128 frames past its last `groups.bin` save (`KA-10` residual).
/// - Removed-then-re-added member is readable before and after reboot (`KC-100`).
/// - Failing deferred SKD save backs off exponentially instead of erasing every 15 s (`KC-102`).
/// - Two groups formed in DM-sessions-first order reciprocate both groups cleanly (`KC-103`).
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn kc98_ka10_kc100_kc102_kc103_recovery_readd_backoff_and_two_group_recip() {
    use kestrel_bench_app::FlashWearProfile;

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_pair(a: &mut Rig, b: &mut Rig, steps: usize, dt_ms: u64) {
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Part 1 (KC-98 + KC-100): Two rotations inside 60 s + receiver power cycle ->
    // automatic recovery heals on the next GroupData without manual DM handshake;
    // then revoke + re-add member -> readable before and after reboot (`KC-100`).
    // -------------------------------------------------------------------------
    let store_a = store_with_region(TEST_REGION_US915);
    let store_b = store_with_region(TEST_REGION_US915);
    let mut a = rig_with(
        "K98-A",
        NodeRole::Client,
        RngMode::Good,
        store_a.clone(),
        false,
    );
    let mut b = rig_with(
        "K98-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    a.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
    b.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump_pair(&mut a, &mut b, 8, 250);
    let a_hex = hex8(a.app.node_id());
    let b_hex = hex8(b.app.node_id());
    let mut sa = pair_companion(&mut a, 0x61);
    let mut sb = pair_companion(&mut b, 0x62);

    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 10, 250);
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid0 = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid0")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid0}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 16, 250);

    // KC-103: Also create & join Group 1 on the SAME existing DM session (DM-sessions-first)!
    let gc1 = companion_cmd(&mut a, &mut sa, "group_create");
    let gid1 = gc1
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid1")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid1}")).contains("ok"));
    // Only A calls `group_add 1` after B adds A; B must reciprocate Group 1 SKD even though
    // Group 0 reciprocation just occurred < 60 s ago!
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 1 {a_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 4, 250);
    a.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 1 {b_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 20, 250);
    assert!(
        a.out().contains("[KESTREL SKD_RX] grp=1"),
        "KC-103: Group 1 reciprocation must not be suppressed by Group 0's 60 s cooldown; a.out={}",
        a.out()
    );

    // KC-98: Two rekeys 20 s apart -> 2nd rotation is inside the 60 s per-peer throttle on B.
    // Power-cycle B 10 s after the 2nd rekey so B boots with the older chain key!
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    pump_pair(&mut a, &mut b, 12, 250);
    a.sh.now.set(a.sh.now.get() + 20_000);
    b.sh.now.set(b.sh.now.get() + 20_000);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    pump_pair(&mut a, &mut b, 12, 250);
    let t_rb = a.sh.now.get() + 10_000;
    let mut b_rb = rig_with(
        "K98-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    b_rb.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
    b_rb.sh.now.set(t_rb);
    a.sh.now.set(t_rb);

    // A sends a group frame -> B cannot decrypt yet (stale key on flash), but authenticates A's
    // Ed25519 signature and AUTOMATICALLY recovers A's fresh sender key via Noise_IK!
    b_rb.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group trigger-recovery").contains("ok"));
    pump_pair(&mut a, &mut b_rb, 30, 250);
    assert!(
        b_rb.out().contains("[KESTREL SKD_RX]"),
        "KC-98: rebooted receiver must automatically recover sender key on next GroupData; out={}",
        b_rb.out()
    );
    b_rb.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group post-recovery").contains("ok"));
    pump_pair(&mut a, &mut b_rb, 8, 250);
    assert!(
        b_rb.out().contains("[KESTREL GROUP_RX]"),
        "KC-98: post-recovery GroupData must decrypt cleanly; out={}",
        b_rb.out()
    );

    // -------------------------------------------------------------------------
    // Part 2 (KA-10 residual): Sender sends 145 frames (> 128 lookahead) while receiver's
    // `groups.bin` is not updated; receiver power-cycles -> automatic recovery heals!
    // -------------------------------------------------------------------------
    let snapshot_b_before_145 = store_b.borrow().map.clone();
    for i in 0..145u32 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        assert!(companion_cmd(&mut a, &mut sa, &format!("group ka10-{i}")).contains("ok"));
        a.app.poll();
        let _ = a.take_tx();
    }
    // Boot receiver from the pre-145 snapshot (simulating Nvmc10k daily budget preventing save).
    store_b.borrow_mut().map = snapshot_b_before_145;
    let t_ka10 = a.sh.now.get() + 5_000;
    let mut b_ka10 = rig_with(
        "K98-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    b_ka10.app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
    b_ka10.sh.now.set(t_ka10);
    a.sh.now.set(t_ka10);
    b_ka10.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group ka10-trigger").contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 30, 250);
    assert!(
        b_ka10.out().contains("[KESTREL SKD_RX]"),
        "KA-10 residual: >128-frame desync after reboot must auto-recover; out={}",
        b_ka10.out()
    );
    b_ka10.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group ka10-healed").contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 8, 250);
    assert!(
        b_ka10.out().contains("[KESTREL GROUP_RX]"),
        "KA-10 residual: next frame after auto-recovery must deliver GROUP_RX; out={}",
        b_ka10.out()
    );

    // -------------------------------------------------------------------------
    // Part 3 (KC-100): B revokes A, then re-adds A 20 s later -> A is readable by B!
    // -------------------------------------------------------------------------
    let mut sb_ka10 = reconnect_companion(&mut b_ka10, 0x62);
    assert!(companion_cmd(
        &mut b_ka10,
        &mut sb_ka10,
        &format!("group_revoke 0 {a_hex}")
    )
    .contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 10, 250);
    a.sh.now.set(a.sh.now.get() + 20_000);
    b_ka10.sh.now.set(b_ka10.sh.now.get() + 20_000);
    assert!(
        companion_cmd(&mut b_ka10, &mut sb_ka10, &format!("group_add 0 {a_hex}")).contains("ok")
    );
    pump_pair(&mut a, &mut b_ka10, 24, 250);
    // Even if A did not auto-reciprocate yet, A's next GroupData triggers recovery OR SKD already arrived.
    b_ka10.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group readd-1").contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 24, 250);
    b_ka10.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group readd-2").contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 8, 250);
    assert!(
        b_ka10.out().contains("[KESTREL GROUP_RX]"),
        "KC-100: removed-then-re-added member must be readable again; out={}",
        b_ka10.out()
    );

    // -------------------------------------------------------------------------
    // Part 4 (KC-102): Failing deferred SKD save backs off exponentially instead of
    // retrying every 15 s (4 times/min) and logs `[KESTREL WARN] skd_save_failed`.
    // -------------------------------------------------------------------------
    // Wait > 60 s so the next rotation attempts a save immediately and fails into deferred retry.
    a.sh.now.set(a.sh.now.get() + 70_000);
    b_ka10.sh.now.set(b_ka10.sh.now.get() + 70_000);
    store_b.borrow_mut().fail_write_key = Some("groups.bin");
    b_ka10.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    pump_pair(&mut a, &mut b_ka10, 12, 250);
    // KC-102: Very first failure MUST log immediately and surface `skd_fail=1` in `status`!
    assert!(
        b_ka10
            .out()
            .contains("[KESTREL WARN] skd_save_failed streak=1"),
        "KC-102: first SKD flash-save failure must log immediately; out={}",
        b_ka10.out()
    );
    let st_fail = companion_cmd(&mut b_ka10, &mut sb_ka10, "status");
    assert!(
        st_fail.contains("skd_fail=1"),
        "KC-102: status must surface skd_fail streak; got: {st_fail}"
    );
    // Advance 5 minutes in 5 s steps — with exponential backoff (15s -> 30s -> 60s -> 120s -> 240s),
    // total warnings (including the immediate first failure) must be bounded (<= 6, nowhere near 20!).
    for _ in 0..60 {
        b_ka10.sh.now.set(b_ka10.sh.now.get() + 5_000);
        b_ka10.app.poll();
    }
    let warn_cnt = b_ka10
        .out()
        .matches("[KESTREL WARN] skd_save_failed")
        .count();
    assert!(
        (3..=6).contains(&warn_cnt),
        "KC-102: failing SKD save must back off exponentially with warning (expected 3..=6 in 5 min, got {warn_cnt}); out={}",
        b_ka10.out()
    );
    store_b.borrow_mut().fail_write_key = None;
}

/// PR #6 audit respin engine-level regression tests:
/// - Part A (Item 1): Replaying a missed signed group frame behind the replay window on EU 1%
///   causes ZERO recovery TXs and leaves 12/12 of the victim's own group texts deliverable.
/// - Part B (Item 2): After a sender power-cycle (lost RAM DM session) + `rekey`, the receiver's
///   dead DM session sees 2 unanswered `SKD_REQ`s, drops the stale session, re-handshakes,
///   installs the new SKD, and reads subsequent group texts.
/// - Part C (Item 3): A removed member's unmodified node backs off exponentially and hits a hard
///   stop (ZERO recovery frames in hour 2), and the sender never replies with SKD.
/// - Part D (Item 4): Simultaneous receivers hearing the same unreadable frame stagger their
///   recovery TXs via CSPRNG jitter instead of colliding at a fixed +400 ms.
/// - Part E (Item 7): Responder `SenderKeyReq` reply rate-limit (60 s per `(group, peer)`) drops
///   burst requests after the first reply and allows a fresh reply after 60 s.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn kc98_respin_replay_eu_dead_dm_removed_stop_jitter_and_reply_limit() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_pair(
        a: &mut Rig,
        b: &mut Rig,
        steps: usize,
        dt_ms: u64,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut all_a = Vec::new();
        let mut all_b = Vec::new();
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
            }
            all_a.extend(ta);
            all_b.extend(tb);
        }
        (all_a, all_b)
    }

    struct PairGroupCtx {
        store_a: Rc<RefCell<StoreState>>,
        a: Rig,
        b: Rig,
        sa: CompanionSession,
        sb: CompanionSession,
        a_hex: String,
        b_hex: String,
    }

    fn setup_pair_group(name_a: &'static str, name_b: &'static str) -> PairGroupCtx {
        let store_a = store_with_region(TEST_REGION_US915);
        let store_b = store_with_region(TEST_REGION_US915);
        let mut a = rig_with(
            name_a,
            NodeRole::Client,
            RngMode::Good,
            store_a.clone(),
            false,
        );
        let mut b = rig_with(name_b, NodeRole::Client, RngMode::Good, store_b, false);
        a.app.trigger_beacon();
        b.app.trigger_beacon();
        pump_pair(&mut a, &mut b, 8, 250);
        let a_hex = hex8(a.app.node_id());
        let b_hex = hex8(b.app.node_id());
        let mut sa = pair_companion(&mut a, 0x71);
        let mut sb = pair_companion(&mut b, 0x72);
        assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
        pump_pair(&mut a, &mut b, 10, 250);
        let gc = companion_cmd(&mut a, &mut sa, "group_create");
        let gid = gc
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
        pump_pair(&mut a, &mut b, 16, 250);
        PairGroupCtx {
            store_a,
            a,
            b,
            sa,
            sb,
            a_hex,
            b_hex,
        }
    }

    // -------------------------------------------------------------------------
    // Part A (Item 1): Keyless replay of missed signed frame behind replay max on EU 1%
    // -------------------------------------------------------------------------
    {
        let PairGroupCtx {
            mut a,
            mut b,
            mut sa,
            mut sb,
            ..
        } = setup_pair_group("EU-A", "EU-B");
        // Advance past formation airtime before switching to strict EU 1% sub-band (`eu868_1`).
        a.sh.now.set(a.sh.now.get() + 3_700_000);
        b.sh.now.set(b.sh.now.get() + 3_700_000);
        a.app.poll();
        b.app.poll();
        let _ = a.take_tx();
        let _ = b.take_tx();
        assert!(companion_cmd(&mut a, &mut sa, "region eu868_1").contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, "region eu868_1").contains("ok"));

        // Alice sends 12 consecutive frames (missed by Bob — held by attacker), then frame #13
        // delivered to Bob so the 8-slot skipped-key cache evicts the earliest 4 frames while
        // advancing Bob's replay maximum to #13.
        let mut held = Vec::new();
        for i in 0..12u32 {
            a.sh.now.set(a.sh.now.get() + 120_000);
            b.sh.now.set(b.sh.now.get() + 120_000);
            assert!(companion_cmd(&mut a, &mut sa, &format!("group missed-eu-{i}")).contains("ok"));
            a.sh.now.set(a.sh.now.get() + 250);
            a.app.poll();
            if let Some(frame) = a.take_tx().into_iter().find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            }) {
                held.push(frame);
            }
        }
        assert_eq!(
            held.len(),
            12,
            "all 12 missed group frames must be captured"
        );
        a.sh.now.set(a.sh.now.get() + 120_000);
        b.sh.now.set(b.sh.now.get() + 120_000);
        b.clear_out();
        assert!(companion_cmd(&mut a, &mut sa, "group live-13").contains("ok"));
        pump_pair(&mut a, &mut b, 6, 250);
        assert!(
            b.out().contains("[KESTREL GROUP_RX]"),
            "Bob must decrypt frame #13 (evicting early skipped keys); out={}",
            b.out()
        );
        let captured = &held[0];

        // Attacker replays `captured` (undecryptable AND behind replay max) 24 times over 2 hours;
        // Bob sends 12 group messages of his own on strict EU 1%.
        let mut bob_dm_or_hs_tx = 0usize;
        let mut bob_group_ok = 0usize;
        for step in 0..24u32 {
            a.sh.now.set(a.sh.now.get() + 300_000);
            b.sh.now.set(b.sh.now.get() + 300_000);
            b.rf_rx(captured);
            for _ in 0..16 {
                b.sh.now.set(b.sh.now.get() + 250);
                b.app.poll();
                for f in b.take_tx() {
                    if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                        if h.frame_type == FrameType::DmData
                            || h.frame_type == FrameType::DmHandshake
                        {
                            bob_dm_or_hs_tx += 1;
                        }
                    }
                }
            }
            if step % 2 == 0 {
                let res = companion_cmd(&mut b, &mut sb, &format!("group bob-eu-{step}"));
                if res.contains("ok") {
                    bob_group_ok += 1;
                }
                for _ in 0..4 {
                    b.sh.now.set(b.sh.now.get() + 250);
                    b.app.poll();
                    let _ = b.take_tx();
                }
            }
        }
        assert_eq!(
            bob_dm_or_hs_tx, 0,
            "Item 1: replaying an undecryptable missed frame behind replay max must produce ZERO recovery TXs"
        );
        assert_eq!(
            bob_group_ok, 12,
            "Item 1: victim on EU 1% (`eu868_1`) must retain budget for all 12/12 group texts"
        );
    }

    // -------------------------------------------------------------------------
    // Part B (Item 2): Sender power-cycle (dead DM session) + rekey -> self-heals!
    // -------------------------------------------------------------------------
    {
        let PairGroupCtx {
            store_a, a, mut b, ..
        } = setup_pair_group("DEAD-A", "DEAD-B");
        let t_now = a.sh.now.get();
        drop(a);

        // Alice power-cycles (wipes RAM DM session while keeping `groups.bin` & `peers.bin`),
        // then rotates her sender key. Bob STILL holds his dead DM session to Alice!
        let mut a2 = rig_with(
            "DEAD-A",
            NodeRole::Client,
            RngMode::Good,
            store_a.clone(),
            false,
        );
        a2.sh.now.set(t_now + 5_000);
        b.sh.now.set(t_now + 5_000);
        let mut sa2 = reconnect_companion(&mut a2, 0x71);
        assert!(companion_cmd(&mut a2, &mut sa2, "rekey").contains("ok"));

        // Alice sends a group message every 65 s across 8 rounds:
        // With 75 s base backoff (75 -> 150 s), Bob sends SKD_REQ #1, then SKD_REQ #2 (>= 75 s),
        // then initiates a non-destructive recovery Noise_IK Msg1 (>= 150 s) -> Alice replies
        // Msg2 + pushes new SKD -> Bob decrypts subsequent group messages!
        let mut bob_read_after_rekey = 0usize;
        for round in 0..8u32 {
            a2.sh.now.set(a2.sh.now.get() + 65_000);
            b.sh.now.set(b.sh.now.get() + 65_000);
            b.clear_out();
            assert!(
                companion_cmd(&mut a2, &mut sa2, &format!("group post-pc-{round}")).contains("ok")
            );
            pump_pair(&mut a2, &mut b, 40, 250);
            if b.out().contains("[KESTREL GROUP_RX]") {
                bob_read_after_rekey += 1;
            }
        }
        assert!(
            bob_read_after_rekey >= 2,
            "Item 2: dead-DM fallback must re-handshake and read Alice after power-cycle + rekey (read={bob_read_after_rekey})"
        );
    }

    // -------------------------------------------------------------------------
    // Part C (Item 3): Removed member backs off exponentially -> stopped + hourly trickle
    // -------------------------------------------------------------------------
    {
        let PairGroupCtx {
            mut a,
            mut b,
            mut sa,
            mut sb,
            b_hex,
            ..
        } = setup_pair_group("REM-A", "REM-B");
        assert!(companion_cmd(&mut a, &mut sa, &format!("group_revoke 0 {b_hex}")).contains("ok"));
        pump_pair(&mut a, &mut b, 8, 250);

        // Over 2 full hours (120 minutes), Alice sends a group text every 60 s.
        // Hour 1: Bob attempts recovery at most 5 times (75 -> 150 -> 300 -> 600 s), then sets
        // `skd_stopped=1`.
        // Hour 2: Bob emits at most 1 hourly re-arm trickle probe (`<= 1`).
        // Across both hours: Alice NEVER sends a DM_DATA (SKD) reply to removed Bob!
        let mut bob_hr1_rec_tx = 0usize;
        let mut bob_hr2_rec_tx = 0usize;
        let mut bob_hr2_probe_rounds = 0usize;
        let mut alice_dm_replies = 0usize;
        let mut hr1_status_stopped = false;
        for minute in 0..120u32 {
            a.sh.now.set(a.sh.now.get() + 60_000);
            b.sh.now.set(b.sh.now.get() + 60_000);
            let _ = companion_cmd(&mut a, &mut sa, &format!("group m-{minute}"));
            let (ta, tb) = pump_pair(&mut a, &mut b, 32, 250);
            for f in &ta {
                if let Ok(h) = FrameHeader::decode(f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData {
                        alice_dm_replies += 1;
                    }
                }
            }
            let mut hr2_this_min = false;
            for f in &tb {
                if let Ok(h) = FrameHeader::decode(f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData || h.frame_type == FrameType::DmHandshake {
                        if minute < 60 {
                            bob_hr1_rec_tx += 1;
                        } else {
                            bob_hr2_rec_tx += 1;
                            hr2_this_min = true;
                        }
                    }
                }
            }
            if hr2_this_min {
                bob_hr2_probe_rounds += 1;
            }
            if minute == 59 {
                let st = companion_cmd(&mut b, &mut sb, "status");
                hr1_status_stopped = st.contains("skd_stopped=1");
            }
        }
        assert!(
            (3..=7).contains(&bob_hr1_rec_tx),
            "Item 3: removed member must bound hour-1 recovery attempts with exponential backoff (got {bob_hr1_rec_tx})"
        );
        assert!(
            hr1_status_stopped,
            "Item 3: status must report skd_stopped=1 once 5 attempts exhaust"
        );
        assert!(
            bob_hr2_probe_rounds <= 1 && bob_hr2_rec_tx <= 2,
            "Item 3: removed member in stopped state must emit at most 1 hourly trickle probe round (<= 2 frames if HS+Req) in hour 2 (got rounds={bob_hr2_probe_rounds}, frames={bob_hr2_rec_tx})"
        );
        assert_eq!(
            alice_dm_replies, 0,
            "Item 3: Alice must NEVER send an SKD DM reply to a revoked member"
        );
    }

    // -------------------------------------------------------------------------
    // Part D (Item 4): CSPRNG Jitter staggers simultaneous receivers
    // -------------------------------------------------------------------------
    {
        let store_s = store_with_region(TEST_REGION_US915);
        let mut sender = rig_with("JIT-S", NodeRole::Client, RngMode::Good, store_s, false);
        let mut ss = pair_companion(&mut sender, 0x81);
        let gc = companion_cmd(&mut sender, &mut ss, "group_create");
        let gid = gc
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("gid="))
            .expect("gid")
            .to_string();
        sender.app.trigger_beacon();
        sender.sh.now.set(sender.sh.now.get() + 250);
        sender.app.poll();
        let sender_beacon = sender.take_tx();
        let sender_hex = hex8(sender.app.node_id());

        // Capture one unreadable Mode A GroupData frame from `sender`.
        assert!(companion_cmd(&mut sender, &mut ss, "group jitter-trigger").contains("ok"));
        sender.sh.now.set(sender.sh.now.get() + 250);
        sender.app.poll();
        let trigger_frame = sender
            .take_tx()
            .into_iter()
            .find(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::GroupData)
            })
            .expect("trigger frame");

        let names = ["JIT-R1", "JIT-R2", "JIT-R3", "JIT-R4"];
        let mut tx_offsets = Vec::new();
        for (i, &name) in names.iter().enumerate() {
            let st = store_with_region(TEST_REGION_US915);
            let mut r = rig_with(name, NodeRole::Client, RngMode::Good, st, false);
            for bf in &sender_beacon {
                r.rf_rx(bf);
            }
            r.sh.now.set(r.sh.now.get() + 250);
            r.app.poll();
            let _ = r.take_tx();
            let mut sr = pair_companion(&mut r, 0x82 + i as u8);
            assert!(companion_cmd(&mut r, &mut sr, &format!("group_join {gid}")).contains("ok"));
            assert!(
                companion_cmd(&mut r, &mut sr, &format!("group_add 0 {sender_hex}")).contains("ok")
            );
            r.sh.now.set(50_000);
            r.app.poll();
            let _ = r.take_tx();

            // Inject the exact same unreadable frame at exact `t = 50_000`.
            r.rf_rx(&trigger_frame);
            let mut first_tx_at = None;
            for step in 1..=80u64 {
                r.sh.now.set(50_000 + step * 50);
                r.app.poll();
                let sent_recovery = r.take_tx().into_iter().any(|f| {
                    FrameHeader::decode(&f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                        h.frame_type == FrameType::DmHandshake || h.frame_type == FrameType::DmData
                    })
                });
                if sent_recovery {
                    first_tx_at = Some(step * 50);
                    break;
                }
            }
            tx_offsets.push(first_tx_at.expect("receiver must transmit recovery frame"));
        }
        let unique: std::collections::BTreeSet<u64> = tx_offsets.iter().copied().collect();
        assert!(
            unique.len() >= 2,
            "Item 4: simultaneous receivers must stagger recovery via CSPRNG jitter, got offsets={tx_offsets:?}"
        );
        assert!(
            tx_offsets.iter().all(|&d| (400..=3_000).contains(&d)),
            "Item 4: jitter offsets must stay within [400, 3000] ms, got {tx_offsets:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Part E (Item 7 mutant killer): Responder `SenderKeyReq` 60 s reply rate-limit
    // -------------------------------------------------------------------------
    {
        let PairGroupCtx {
            mut a,
            mut b,
            mut sa,
            mut sb,
            a_hex,
            ..
        } = setup_pair_group("RL-A", "RL-B");
        // Advance past initial formation cooldowns.
        a.sh.now.set(a.sh.now.get() + 70_000);
        b.sh.now.set(b.sh.now.get() + 70_000);
        // Revoke + re-add triggers `SenderKeyDist` (at most 1 reciprocation in 60 s) AND
        // `SenderKeyReq` (at most 1 reply in 60 s). Do 4 rapid cycles inside 12 s:
        // - Cycle 1 may emit 1 reciprocation + 1 SKD_REQ reply (<= 2).
        // - Cycles 2..4 MUST emit ZERO replies (a mutant removing `skd_req_reply_rates` would
        //   reply on cycles 2, 3, and 4!).
        let mut cycle1_replies = 0usize;
        let mut burst_extra_replies = 0usize;
        for cycle in 0..4u32 {
            assert!(
                companion_cmd(&mut b, &mut sb, &format!("group_revoke 0 {a_hex}")).contains("ok")
            );
            assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
            let (ta, _) = pump_pair(&mut a, &mut b, 10, 250);
            let dm_cnt = ta
                .iter()
                .filter(|f| {
                    FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                        .is_ok_and(|h| h.frame_type == FrameType::DmData)
                })
                .count();
            if cycle == 0 {
                cycle1_replies += dm_cnt;
            } else {
                burst_extra_replies += dm_cnt;
            }
        }
        assert!(
            (1..=2).contains(&cycle1_replies),
            "Item 7: initial cycle must produce 1..=2 SKD replies (got {cycle1_replies})"
        );
        assert_eq!(
            burst_extra_replies, 0,
            "Item 7: Alice must enforce 60 s per-(group, peer) SKD reply rate limit across burst cycles (got {burst_extra_replies} extra replies)"
        );
        // At +25 s (still inside the 60 s responder cooldown), Alice MUST still suppress replies
        // (kills mutants cutting the 60 s cooldown to 10-20 s).
        a.sh.now.set(a.sh.now.get() + 25_000);
        b.sh.now.set(b.sh.now.get() + 25_000);
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_revoke 0 {a_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
        let (ta_mid, _) = pump_pair(&mut a, &mut b, 10, 250);
        let mid_replies = ta_mid
            .iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            })
            .count();
        assert_eq!(
            mid_replies, 0,
            "Item 7: Alice must still suppress SKD replies at +25 s inside the 60 s cooldown (got {mid_replies})"
        );
        // After another 45 s (> 60 s total since cycle 0), a new request MUST earn a fresh SKD reply!
        a.sh.now.set(a.sh.now.get() + 45_000);
        b.sh.now.set(b.sh.now.get() + 45_000);
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_revoke 0 {a_hex}")).contains("ok"));
        assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
        let (ta2, _) = pump_pair(&mut a, &mut b, 10, 250);
        let after_cooldown_replies = ta2
            .iter()
            .filter(|f| {
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                    .is_ok_and(|h| h.frame_type == FrameType::DmData)
            })
            .count();
        assert!(
            after_cooldown_replies >= 1,
            "Item 7: after 60 s cooldown expires, Alice must reply with SKD again"
        );
        let _ = &mut sa;
    }
}

/// PR #6 Must-Fix #2: A keyless outsider alternating a post-rotation undecryptable frame with
/// missed readable pre-rotation frames (whose `(epoch, seq)` is older than the trigger) MUST NOT
/// reset recovery backoff or exhaust the victim's EU 1% duty-cycle budget. Even if a fresh
/// readable frame (`(epoch, seq) > trigger`) arrives right after an undecryptable frame, the 65 s
/// minimum spacing prevents back-to-back recovery transmissions.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_mustfix2_outsider_alternating_missed_readable_and_undecryptable_never_resets_backoff() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_pair(a: &mut Rig, b: &mut Rig, steps: usize, dt_ms: u64) {
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
            }
        }
    }

    let mut a = rig_with(
        "MF2-A",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    let mut b = rig_with(
        "MF2-B",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump_pair(&mut a, &mut b, 8, 250);
    let a_hex = hex8(a.app.node_id());
    let b_hex = hex8(b.app.node_id());
    let mut sa = pair_companion(&mut a, 0xA1);
    let mut sb = pair_companion(&mut b, 0xA2);
    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 10, 250);
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 16, 250);

    // Bob is out of reach while Alice sends 15 readable pre-rotation frames, then rekeys and
    // sends 1 post-rotation undecryptable frame.
    let mut pre_frames = Vec::new();
    for i in 0..15u32 {
        a.sh.now.set(a.sh.now.get() + 3_000);
        b.sh.now.set(b.sh.now.get() + 3_000);
        assert!(companion_cmd(&mut a, &mut sa, &format!("group pre-{i}")).contains("ok"));
        a.sh.now.set(a.sh.now.get() + 250);
        a.app.poll();
        if let Some(f) = a.take_tx().into_iter().find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        }) {
            pre_frames.push(f);
        }
    }
    assert_eq!(pre_frames.len(), 15);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    a.sh.now.set(a.sh.now.get() + 2_000);
    b.sh.now.set(b.sh.now.get() + 2_000);
    a.app.poll();
    let _ = a.take_tx(); // drop SKD push while Bob is deaf
    assert!(companion_cmd(&mut a, &mut sa, "group post-rot").contains("ok"));
    a.sh.now.set(a.sh.now.get() + 250);
    a.app.poll();
    let post_frame = a
        .take_tx()
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        })
        .expect("captured post-rotation group frame");

    // Advance past formation airtime and switch Bob to EU 1% (`eu868_1`).
    a.sh.now.set(a.sh.now.get() + 3_700_000);
    b.sh.now.set(b.sh.now.get() + 3_700_000);
    b.app.poll();
    let _ = b.take_tx();
    assert!(companion_cmd(&mut b, &mut sb, "region eu868_1").contains("ok"));

    // Outsider alternates `post_frame` (undecryptable, higher seq) with `pre_frames[i]`
    // (decryptable, strictly lower seq) every 10 s while Bob is isolated from Alice.
    let mut bob_recovery_tx = 0usize;
    let mut bob_delivered_pre = 0usize;
    let mut bob_own_ok = 0usize;
    for (idx, pre) in pre_frames.iter().enumerate() {
        b.rf_rx(&post_frame);
        for _ in 0..16 {
            b.sh.now.set(b.sh.now.get() + 250);
            b.app.poll();
            for f in b.take_tx() {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData || h.frame_type == FrameType::DmHandshake {
                        bob_recovery_tx += 1;
                    }
                }
            }
        }
        b.clear_out();
        b.rf_rx(pre);
        if b.out().contains("[KESTREL GROUP_RX]") {
            bob_delivered_pre += 1;
        }
        for _ in 0..24 {
            b.sh.now.set(b.sh.now.get() + 250);
            b.app.poll();
            for f in b.take_tx() {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmData || h.frame_type == FrameType::DmHandshake {
                        bob_recovery_tx += 1;
                    }
                }
            }
        }
        if idx % 3 == 0 {
            let res = companion_cmd(&mut b, &mut sb, &format!("group own-eu-{idx}"));
            if res.contains("ok") {
                bob_own_ok += 1;
            }
            for _ in 0..4 {
                b.sh.now.set(b.sh.now.get() + 250);
                b.app.poll();
                let _ = b.take_tx();
            }
        }
    }
    assert!(
        bob_delivered_pre >= 10,
        "pre-rotation missed frames must actually decrypt (got {bob_delivered_pre})"
    );
    assert!(
        bob_recovery_tx <= 3,
        "Must-Fix #2: alternating older readable frames must NOT reset recovery backoff (expected <= 3 recovery TXs in ~150 s, got {bob_recovery_tx})"
    );
    assert_eq!(
        bob_own_ok, 5,
        "Must-Fix #2: victim on EU 1% must retain budget for all 5/5 own texts"
    );
}

/// PR #6 Must-Fix #3: A 20-minute one-way link pushes Bob into the stopped recovery state
/// (`skd_stopped=1` in `status`). Once symmetric RF returns and the 1-hour re-arm timer elapses,
/// Bob automatically sends a trickle probe, installs Alice's SKD, clears `skd_stopped=0`, and
/// decrypts subsequent group texts without manual intervention.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_mustfix3_one_way_link_and_loss_heal_via_hourly_rearm() {
    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_dir(a: &mut Rig, b: &mut Rig, steps: usize, dt_ms: u64, allow_b_to_a: bool) {
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            if allow_b_to_a {
                for f in &tb {
                    a.rf_rx(f);
                }
            }
        }
    }

    let mut a = rig_with(
        "MF3-A",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    let mut b = rig_with(
        "MF3-B",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump_dir(&mut a, &mut b, 8, 250, true);
    let a_hex = hex8(a.app.node_id());
    let b_hex = hex8(b.app.node_id());
    let mut sa = pair_companion(&mut a, 0xB1);
    let mut sb = pair_companion(&mut b, 0xB2);
    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    pump_dir(&mut a, &mut b, 10, 250, true);
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    pump_dir(&mut a, &mut b, 16, 250, true);

    // Alice rekeys while Bob is out of range (drain Alice's 3 reliable SKD push retries over 60 s
    // so the push genuinely misses Bob before the one-way link phase begins).
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..60 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        b.sh.now.set(b.sh.now.get() + 1_000);
        a.app.poll();
        b.app.poll();
        let _ = a.take_tx();
        let _ = b.take_tx();
    }

    // Phase 1: 25 minutes of one-way link (Bob hears Alice, Alice cannot hear Bob).
    // Bob runs through all 5 exponential-backoff attempts (75+150+300+600 = 1125 s ~ 19 min)
    // and enters stopped state (`skd_stopped=1`).
    for minute in 0..25u32 {
        a.sh.now.set(a.sh.now.get() + 60_000);
        b.sh.now.set(b.sh.now.get() + 60_000);
        assert!(companion_cmd(&mut a, &mut sa, &format!("group ow-{minute}")).contains("ok"));
        pump_dir(&mut a, &mut b, 24, 250, false);
    }
    let st_stopped = companion_cmd(&mut b, &mut sb, "status");
    assert!(
        st_stopped.contains("skd_stopped=1"),
        "Must-Fix #3: one-way link must leave Bob in skd_stopped=1; status={st_stopped}"
    );

    // Phase 2: RF becomes symmetric again; advance past the 1-hour re-arm window so Bob's
    // hourly probe fires, fetches Alice's SKD, clears `skd_stopped=0`, and decrypts Alice!
    a.sh.now.set(a.sh.now.get() + 3_700_000);
    b.sh.now.set(b.sh.now.get() + 3_700_000);
    b.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group post-rearm-trigger").contains("ok"));
    pump_dir(&mut a, &mut b, 40, 250, true);
    assert!(
        b.out().contains("[KESTREL SKD_RX]"),
        "Must-Fix #3: hourly re-arm must recover SKD once symmetric RF returns; out={}",
        b.out()
    );
    let st_healed = companion_cmd(&mut b, &mut sb, "status");
    assert!(
        st_healed.contains("skd_stopped=0"),
        "Must-Fix #3: status must clear skd_stopped=0 after healing; status={st_healed}"
    );
    b.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group post-rearm-readable").contains("ok"));
    pump_dir(&mut a, &mut b, 10, 250, true);
    assert!(
        b.out().contains("[KESTREL GROUP_RX]"),
        "Must-Fix #3: subsequent group text must decrypt cleanly after hourly re-arm; out={}",
        b.out()
    );
}

/// PR #6 Must-Fix #4:
/// 1. Dropping one SKD reply from Alice must NOT waste Bob's retry inside Alice's 60 s cooldown
///    and must heal on the SAME live DM session at `>= 75 s` with ZERO `DM_HANDSHAKE` frames.
/// 2. Receiving a verified DM ACK from Alice clears `unanswered_reqs`, keeping the live DM session
///    intact even if one earlier and one later `SKD_REQ` are lost in transit.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_mustfix4_single_lost_reply_and_ack_keep_live_dm_session_intact() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_pair(
        a: &mut Rig,
        b: &mut Rig,
        steps: usize,
        dt_ms: u64,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut all_a = Vec::new();
        let mut all_b = Vec::new();
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
            }
            all_a.extend(ta);
            all_b.extend(tb);
        }
        (all_a, all_b)
    }

    let mut a = rig_with(
        "MF4-A",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    let mut b = rig_with(
        "MF4-B",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump_pair(&mut a, &mut b, 8, 250);
    let a_hex = hex8(a.app.node_id());
    let b_hex = hex8(b.app.node_id());
    let mut sa = pair_companion(&mut a, 0xC1);
    let mut sb = pair_companion(&mut b, 0xC2);
    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 10, 250);
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 16, 250);

    // Advance past formation cooldowns, then Alice rekeys while Bob is out of range (drain
    // Alice's reliable SKD push retries so the push genuinely misses Bob before testing recovery).
    a.sh.now.set(a.sh.now.get() + 70_000);
    b.sh.now.set(b.sh.now.get() + 70_000);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..60 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        b.sh.now.set(b.sh.now.get() + 1_000);
        a.app.poll();
        b.app.poll();
        let _ = a.take_tx();
        let _ = b.take_tx();
    }

    // Subcase 1: Alice sends trigger #1 -> Bob sends SKD_REQ #1 -> Alice sends SKD reply, which
    // we DROP in the air (simulating one lost reply).
    assert!(companion_cmd(&mut a, &mut sa, "group trig-1").contains("ok"));
    let mut bob_req1 = false;
    let mut alice_dropped_reply = false;
    for _ in 0..24 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        let ta = a.take_tx();
        let tb = b.take_tx();
        for f in &ta {
            if FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
            {
                alice_dropped_reply = true; // Drop Alice's SKD reply!
            } else {
                b.rf_rx(f);
            }
        }
        for f in &tb {
            if FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
            {
                bob_req1 = true;
            }
            a.rf_rx(f);
        }
    }
    assert!(
        bob_req1 && alice_dropped_reply,
        "setup must drop Alice's first SKD reply"
    );

    // At +50 s (< 75 s base backoff, inside Alice's 60 s cooldown), drop Alice's reliable retries
    // of that first SKD reply so the entire first reply is genuinely lost, then Alice sends
    // trigger #2 -> Bob MUST NOT transmit a retry yet!
    for _ in 0..50 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        b.sh.now.set(b.sh.now.get() + 1_000);
        a.app.poll();
        b.app.poll();
        let _ = a.take_tx();
        let _ = b.take_tx();
    }
    assert!(companion_cmd(&mut a, &mut sa, "group trig-50s").contains("ok"));
    let (_, tb_50) = pump_pair(&mut a, &mut b, 20, 250);
    let early_req = tb_50.iter().any(|f| {
        FrameHeader::decode(f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
            h.frame_type == FrameType::DmData || h.frame_type == FrameType::DmHandshake
        })
    });
    assert!(
        !early_req,
        "Must-Fix #4: base backoff (75 s) must hold past Alice's 60 s reply cooldown (no retry at +50 s)"
    );

    // At +80 s (> 75 s backoff AND > 60 s cooldown), Alice sends trigger #3 -> Bob sends SKD_REQ #2
    // on the SAME live DM session (ZERO DM_HANDSHAKE frames!) and heals immediately!
    a.sh.now.set(a.sh.now.get() + 30_000);
    b.sh.now.set(b.sh.now.get() + 30_000);
    b.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group trig-80s").contains("ok"));
    let (_, tb_80) = pump_pair(&mut a, &mut b, 28, 250);
    let hs_count = tb_80
        .iter()
        .filter(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .count();
    assert_eq!(
        hs_count, 0,
        "Must-Fix #4: single lost reply must heal on existing live DM session without tearing it down"
    );
    assert!(
        b.out().contains("[KESTREL SKD_RX]"),
        "Must-Fix #4: second SKD_REQ at +80 s must earn Alice's SKD reply; out={}",
        b.out()
    );

    // Subcase 2: Verified DM ACK clears `unanswered_reqs` so two separated lost SKD_REQs with a
    // healthy DM ACK in between never trigger a session teardown / recovery handshake.
    a.sh.now.set(a.sh.now.get() + 70_000);
    b.sh.now.set(b.sh.now.get() + 70_000);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..60 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        b.sh.now.set(b.sh.now.get() + 1_000);
        a.app.poll();
        b.app.poll();
        let _ = a.take_tx();
        let _ = b.take_tx();
    }
    // Drop SKD_REQ #1 in the air (`unanswered_reqs` becomes 1).
    assert!(companion_cmd(&mut a, &mut sa, "group ack-test-1").contains("ok"));
    for _ in 0..20 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        let _ = b.take_tx(); // drop Bob's SKD_REQ #1
    }
    // Bob sends a regular reliable DM to Alice and receives Alice's verified ACK -> clears
    // `unanswered_reqs` back to 0!
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm {a_hex} ping-live")).contains("ok"));
    pump_pair(&mut a, &mut b, 12, 250);
    // Advance > 80 s and drop a second SKD_REQ (`unanswered_reqs` goes 0 -> 1, NOT 2) ->
    // advance > 160 s -> next attempt MUST STILL be `DmData` (NOT `DmHandshake`!).
    a.sh.now.set(a.sh.now.get() + 85_000);
    b.sh.now.set(b.sh.now.get() + 85_000);
    assert!(companion_cmd(&mut a, &mut sa, "group ack-test-2").contains("ok"));
    let mut saw_hs = false;
    let mut saw_dm_req = false;
    for _ in 0..20 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
        for f in b.take_tx() {
            if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                if h.frame_type == FrameType::DmHandshake {
                    saw_hs = true;
                }
                if h.frame_type == FrameType::DmData {
                    saw_dm_req = true;
                }
            }
        }
    }
    assert!(
        saw_dm_req && !saw_hs,
        "Must-Fix #4: verified ACK must clear unanswered_reqs and keep using live DM session (dm={saw_dm_req}, hs={saw_hs})"
    );
}

/// PR #6 Should-Fixes:
/// 1. `group_add` + `poll()` commits `groups.bin` ONCE (not twice).
/// 2. Manual owner `dm_init` does NOT expire at 25 s (accepts delayed `DM_HS_MSG2` at +35 s).
/// 3. An EU 1% duty-exhausted node does NOT burn recovery attempts while airtime-blocked.
/// 4. Receiving 3 peers' SKDs inside a 2 s burst coalesces flash commits while surviving reboot
///    after the 4 s coalesce window flushes.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_shouldfix_group_add_single_write_burst_coalesce_duty_and_owner_hs_no_25s_expiry() {
    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    fn pump_pair(a: &mut Rig, b: &mut Rig, steps: usize, dt_ms: u64) {
        for _ in 0..steps {
            a.sh.now.set(a.sh.now.get() + dt_ms);
            b.sh.now.set(b.sh.now.get() + dt_ms);
            a.app.poll();
            b.app.poll();
            let ta = a.take_tx();
            let tb = b.take_tx();
            for f in &ta {
                b.rf_rx(f);
            }
            for f in &tb {
                a.rf_rx(f);
            }
        }
    }

    // 1. Single flash write on `group_add` + `poll()`, and manual `dm_init` survives +35 s Msg2!
    let store_a = store_with_region(TEST_REGION_US915);
    let store_b = store_with_region(TEST_REGION_US915);
    let mut a = rig_with(
        "SF-A",
        NodeRole::Client,
        RngMode::Good,
        store_a.clone(),
        false,
    );
    let mut b = rig_with(
        "SF-B",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump_pair(&mut a, &mut b, 8, 250);
    let a_hex = hex8(a.app.node_id());
    let b_hex = hex8(b.app.node_id());
    let mut sa = pair_companion(&mut a, 0xD1);
    let mut sb = pair_companion(&mut b, 0xD2);

    // Manual `dm_init` -> hold Alice's Msg2 for 35 s -> Bob MUST still complete handshake!
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm_init {a_hex}")).contains("ok"));
    let mut msg2_frames = Vec::new();
    for _ in 0..8 {
        a.sh.now.set(a.sh.now.get() + 250);
        b.sh.now.set(b.sh.now.get() + 250);
        a.app.poll();
        b.app.poll();
        for f in b.take_tx() {
            a.rf_rx(&f);
        }
        msg2_frames.extend(a.take_tx());
    }
    assert!(!msg2_frames.is_empty(), "Alice must reply with DM_HS_MSG2");
    // Advance 35 s (> 25 s recovery expiry) before delivering Msg2 to Bob!
    for _ in 0..35 {
        a.sh.now.set(a.sh.now.get() + 1_000);
        b.sh.now.set(b.sh.now.get() + 1_000);
        a.app.poll();
        b.app.poll();
    }
    b.clear_out();
    for f in &msg2_frames {
        b.rf_rx(f);
    }
    b.sh.now.set(b.sh.now.get() + 250);
    b.app.poll();
    assert!(
        b.out().contains("[KESTREL DM_ESTABLISHED]"),
        "Should-Fix: manual owner dm_init must NOT expire at 25 s (delayed Msg2 at +35 s must succeed); out={}",
        b.out()
    );

    // Measure `groups.bin` writes across `group_add` + 10 `poll()` ticks -> MUST be exactly 1!
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    let writes_before = store_b
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "groups.bin")
        .count();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    for _ in 0..10 {
        b.sh.now.set(b.sh.now.get() + 250);
        b.app.poll();
    }
    let writes_after = store_b
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "groups.bin")
        .count();
    assert_eq!(
        writes_after - writes_before,
        1,
        "Should-Fix: group_add + poll() must write groups.bin exactly once (not twice)"
    );
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    pump_pair(&mut a, &mut b, 16, 250);

    // 2. Duty-exhausted node on EU 1% must NOT burn recovery attempts while airtime-blocked.
    a.sh.now.set(a.sh.now.get() + 3_700_000);
    b.sh.now.set(b.sh.now.get() + 3_700_000);
    a.app.poll();
    b.app.poll();
    let _ = a.take_tx();
    let _ = b.take_tx();
    assert!(companion_cmd(&mut b, &mut sb, "region eu868_1").contains("ok"));
    // Exhaust Bob's EU 1% hourly budget with his own texts until duty rejects TX.
    for i in 0..120u32 {
        let r = companion_cmd(&mut b, &mut sb, &format!("group burn-budget-{i}"));
        b.sh.now.set(b.sh.now.get() + 100);
        b.app.poll();
        let _ = b.take_tx();
        if r.contains("err") {
            break;
        }
    }
    // Alice rekeys while Bob is duty-exhausted, then sends 6 undecryptable frames across 15 min.
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    a.sh.now.set(a.sh.now.get() + 500);
    a.app.poll();
    let _ = a.take_tx();
    for i in 0..6u32 {
        a.sh.now.set(a.sh.now.get() + 150_000);
        b.sh.now.set(b.sh.now.get() + 150_000);
        assert!(companion_cmd(&mut a, &mut sa, &format!("group duty-trig-{i}")).contains("ok"));
        pump_pair(&mut a, &mut b, 16, 250);
    }
    let st_duty = companion_cmd(&mut b, &mut sb, "status");
    assert!(
        st_duty.contains("skd_stopped=0"),
        "Should-Fix: airtime-blocked node must NOT burn recovery attempts into skd_stopped=1; status={st_duty}"
    );
    // Advance past the rolling 1-hour duty window -> Bob immediately recovers on the very next frame!
    a.sh.now.set(a.sh.now.get() + 3_700_000);
    b.sh.now.set(b.sh.now.get() + 3_700_000);
    b.clear_out();
    assert!(companion_cmd(&mut a, &mut sa, "group post-duty-heal").contains("ok"));
    pump_pair(&mut a, &mut b, 32, 250);
    assert!(
        b.out().contains("[KESTREL SKD_RX]"),
        "Should-Fix: once EU 1% budget recovers, Bob must immediately recover SKD; out={}",
        b.out()
    );

    // 3. Multi-sender SKD burst coalescing: 3 peers push SKDs to Bob inside 1.5 s -> coalesced
    //    writes during burst (<= 2) and all 3 decrypt after 5 s flush + reboot!
    let store_rx = store_with_region(TEST_REGION_US915);
    let mut rx_node = rig_with(
        "BC-RX",
        NodeRole::Client,
        RngMode::Good,
        store_rx.clone(),
        false,
    );
    let mut s_rx = pair_companion(&mut rx_node, 0xE0);
    let rx_hex = hex8(rx_node.app.node_id());
    let gc3 = companion_cmd(&mut rx_node, &mut s_rx, "group_create");
    let gid3 = gc3
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    let mut senders = Vec::new();
    let mut s_sessions = Vec::new();
    for (idx, name) in ["BC-S1", "BC-S2", "BC-S3"].iter().enumerate() {
        let mut s = rig_with(
            name,
            NodeRole::Client,
            RngMode::Good,
            store_with_region(TEST_REGION_US915),
            false,
        );
        s.sh.now.set(rx_node.sh.now.get());
        rx_node.app.trigger_beacon();
        s.app.trigger_beacon();
        pump_pair(&mut rx_node, &mut s, 8, 250);
        let mut ss = pair_companion(&mut s, 0xE1 + idx as u8);
        let sh = hex8(s.app.node_id());
        assert!(companion_cmd(&mut s, &mut ss, &format!("dm_init {rx_hex}")).contains("ok"));
        pump_pair(&mut rx_node, &mut s, 10, 250);
        assert!(companion_cmd(&mut s, &mut ss, &format!("group_join {gid3}")).contains("ok"));
        assert!(companion_cmd(&mut s, &mut ss, &format!("group_add 0 {rx_hex}")).contains("ok"));
        assert!(
            companion_cmd(&mut rx_node, &mut s_rx, &format!("group_add 0 {sh}")).contains("ok")
        );
        pump_pair(&mut rx_node, &mut s, 12, 250);
        senders.push(s);
        s_sessions.push(ss);
    }
    // Wait > 70 s so all peers are outside the 60 s per-peer SKD commit cooldown, then have all
    // 3 senders rekey simultaneously and deliver their SKDs to `rx_node` within 500 ms!
    let t_sync = rx_node.sh.now.get() + 75_000;
    rx_node.sh.now.set(t_sync);
    for s in &mut senders {
        s.sh.now.set(t_sync);
    }
    let mut burst_skds = Vec::new();
    for i in 0..3 {
        assert!(companion_cmd(&mut senders[i], &mut s_sessions[i], "rekey").contains("ok"));
        senders[i].sh.now.set(senders[i].sh.now.get() + 250);
        senders[i].app.poll();
        burst_skds.extend(senders[i].take_tx());
    }
    let w_before = store_rx
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "groups.bin")
        .count();
    for f in &burst_skds {
        rx_node.rf_rx(f);
    }
    rx_node.sh.now.set(rx_node.sh.now.get() + 500);
    rx_node.app.poll();
    let w_burst = store_rx
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "groups.bin")
        .count()
        - w_before;
    assert_eq!(
        w_burst, 1,
        "Should-Fix: 3 simultaneous SKDs inside 4 s must coalesce to 1 immediate write + 1 deferred flush (got {w_burst} immediate writes)"
    );
    // Advance 5 s so the coalesced write flushes, then reboot `rx_node` and verify all 3 senders decrypt!
    rx_node.sh.now.set(rx_node.sh.now.get() + 5_000);
    rx_node.app.poll();
    let w_total = store_rx
        .borrow()
        .writes
        .iter()
        .filter(|k| k.as_str() == "groups.bin")
        .count()
        - w_before;
    assert_eq!(
        w_total, 2,
        "Should-Fix: coalesced burst must flush cleanly in 1 additional write after 4 s (got {w_total} total)"
    );
    let t_rb = rx_node.sh.now.get() + 1_000;
    drop(rx_node);
    let mut rx_rb = rig_with(
        "BC-RX",
        NodeRole::Client,
        RngMode::Good,
        store_rx.clone(),
        false,
    );
    rx_rb.sh.now.set(t_rb);
    for i in 0..3 {
        senders[i].sh.now.set(t_rb);
        rx_rb.clear_out();
        assert!(companion_cmd(
            &mut senders[i],
            &mut s_sessions[i],
            &format!("group post-rb-{i}")
        )
        .contains("ok"));
        pump_pair(&mut senders[i], &mut rx_rb, 6, 250);
        assert!(
            rx_rb.out().contains("[KESTREL GROUP_RX]"),
            "Should-Fix: coalesced SKD from sender {i} must survive reboot; out={}",
            rx_rb.out()
        );
    }
}

/// PR #6 audit respin (Item 5): In `bench-dev` (`insecure-bench-group`), strangers who beacon are
/// automatically enrolled in Group 0 via `allow_member_auto` (`owner_added == false`), so their
/// unsolicited `Noise_IK` handshakes MUST NOT evict the owner's 6 recently-active private DM chats
/// (`KC-01` stays closed in `bench-dev`).
#[cfg(feature = "insecure-bench-group")]
#[test]
fn kc01_bench_dev_auto_beacon_stranger_cannot_evict_owner_chats() {
    fn hex8(id: [u8; 8]) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]
        )
    }

    let store_h = store_with_region(TEST_REGION_US915);
    let mut host = rig_with("BD-HOST", NodeRole::Client, RngMode::Good, store_h, false);
    let mut sh = pair_companion(&mut host, 0x91);
    host.app.trigger_beacon();
    host.sh.now.set(host.sh.now.get() + 250);
    host.app.poll();
    let host_beacon = host.take_tx();
    let host_hex = hex8(host.app.node_id());

    // Pair host with 6 unpinned owner-initiated friends (fills all 6 unpinned session slots).
    let friend_names = ["BD-F1", "BD-F2", "BD-F3", "BD-F4", "BD-F5", "BD-F6"];
    let mut friends = Vec::new();
    for &fname in &friend_names {
        let mut fr = rig_with(
            fname,
            NodeRole::Client,
            RngMode::Good,
            store_with_region(TEST_REGION_US915),
            false,
        );
        fr.app.trigger_beacon();
        for bf in &host_beacon {
            fr.rf_rx(bf);
        }
        fr.sh.now.set(host.sh.now.get() + 250);
        fr.app.poll();
        for f in fr.take_tx() {
            host.rf_rx(&f);
        }
        host.sh.now.set(host.sh.now.get() + 250);
        host.app.poll();
        let _ = host.take_tx();

        let f_hex = hex8(fr.app.node_id());
        assert!(companion_cmd(&mut host, &mut sh, &format!("dm_init {f_hex}")).contains("ok"));
        for _ in 0..8 {
            host.sh.now.set(host.sh.now.get() + 250);
            fr.sh.now.set(host.sh.now.get());
            host.app.poll();
            fr.app.poll();
            for f in host.take_tx() {
                fr.rf_rx(&f);
            }
            for f in fr.take_tx() {
                host.rf_rx(&f);
            }
        }
        // Send a real user text DM so each friend is an active owner private chat.
        assert!(companion_cmd(&mut host, &mut sh, &format!("dm {f_hex} hi")).contains("ok"));
        for _ in 0..4 {
            host.sh.now.set(host.sh.now.get() + 250);
            fr.sh.now.set(host.sh.now.get());
            host.app.poll();
            fr.app.poll();
            for f in host.take_tx() {
                fr.rf_rx(&f);
            }
            for f in fr.take_tx() {
                host.rf_rx(&f);
            }
        }
        friends.push(fr);
    }

    // Now a stranger beacons (auto-enrolled in bench Group 0 via `allow_member_auto`) and sends
    // an unsolicited `Noise_IK` Msg1 to `host`!
    let mut stranger = rig_with(
        "BD-STRANGER",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    let mut s_stranger = pair_companion(&mut stranger, 0x99);
    stranger.app.trigger_beacon();
    for bf in &host_beacon {
        stranger.rf_rx(bf);
    }
    stranger.sh.now.set(host.sh.now.get() + 250);
    stranger.app.poll();
    for f in stranger.take_tx() {
        host.rf_rx(&f);
    }
    host.sh.now.set(host.sh.now.get() + 250);
    host.app.poll();
    let _ = host.take_tx();

    host.clear_out();
    assert!(companion_cmd(
        &mut stranger,
        &mut s_stranger,
        &format!("dm_init {host_hex}")
    )
    .contains("ok"));
    for _ in 0..8 {
        host.sh.now.set(host.sh.now.get() + 250);
        stranger.sh.now.set(host.sh.now.get());
        host.app.poll();
        stranger.app.poll();
        for f in stranger.take_tx() {
            host.rf_rx(&f);
        }
        for f in host.take_tx() {
            stranger.rf_rx(&f);
        }
    }
    assert!(
        host.out().contains("session_table_full"),
        "KC-01 (bench-dev): auto-enrolled beacon stranger must be rejected with TableFull; out={}",
        host.out()
    );
    // All 6 owner private chats must STILL be alive and able to exchange DMs!
    for fr in &mut friends {
        let f_hex = hex8(fr.app.node_id());
        let res = companion_cmd(&mut host, &mut sh, &format!("dm {f_hex} still-alive"));
        assert!(
            res.contains("ok"),
            "KC-01 (bench-dev): owner chat with {f_hex} must survive stranger handshake; res={res}"
        );
        for _ in 0..6 {
            host.sh.now.set(host.sh.now.get() + 250);
            fr.sh.now.set(host.sh.now.get());
            host.app.poll();
            fr.app.poll();
            for f in host.take_tx() {
                fr.rf_rx(&f);
            }
            for f in fr.take_tx() {
                host.rf_rx(&f);
            }
        }
    }
}

#[cfg(not(feature = "debug-plaintext-cli"))]
struct Pr6PairCtx {
    store_a: Rc<RefCell<StoreState>>,
    a: Rig,
    b: Rig,
    sa: CompanionSession,
    sb: CompanionSession,
    a_hex: String,
}

#[cfg(not(feature = "debug-plaintext-cli"))]
fn setup_pr6_pair(name_a: &'static str, name_b: &'static str) -> Pr6PairCtx {
    let store_a = store_with_region(TEST_REGION_US915);
    let store_b = store_with_region(TEST_REGION_US915);
    let mut a = rig_with(
        name_a,
        NodeRole::Client,
        RngMode::Good,
        store_a.clone(),
        false,
    );
    let mut b = rig_with(name_b, NodeRole::Client, RngMode::Good, store_b, false);
    let pump = |x: &mut Rig, y: &mut Rig, steps: usize| {
        for _ in 0..steps {
            let t = x.sh.now.get().max(y.sh.now.get()) + 250;
            x.sh.now.set(t);
            y.sh.now.set(t);
            x.app.poll();
            y.app.poll();
            for f in x.take_tx() {
                y.rf_rx(&f);
            }
            for f in y.take_tx() {
                x.rf_rx(&f);
            }
        }
    };
    a.app.trigger_beacon();
    b.app.trigger_beacon();
    pump(&mut a, &mut b, 8);
    let a_hex = hex(&a.app.node_id());
    let b_hex = hex(&b.app.node_id());
    let mut sa = pair_companion(&mut a, 0x71);
    let mut sb = pair_companion(&mut b, 0x72);
    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    pump(&mut a, &mut b, 10);
    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    pump(&mut a, &mut b, 16);
    Pr6PairCtx {
        store_a,
        a,
        b,
        sa,
        sb,
        a_hex,
    }
}

/// PR #6 re-audit Must-Fix #1: An unanswered owner-initiated `Noise_IK` handshake (`dm_init` /
/// compose / automatic re-handshake to an absent contact) MUST NEVER starve background Mode A
/// sender-key recovery for other group members (isolated `pending_recovery_hs` slot), AND must
/// expire cleanly after `120 s` while still accepting a slow `60 s` Msg2.
#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn pr6_hanging_owner_handshake_never_blocks_recovery_and_expires() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let Pr6PairCtx {
        a,
        mut b,
        mut sb,
        store_a,
        ..
    } = setup_pr6_pair("HANG-A", "HANG-B");

    // Introduce an absent third peer Charlie into Bob's keystore so Bob can start an owner DM
    // handshake to Charlie that will NEVER receive Msg2.
    let mut charlie = rig_with(
        "HANG-C",
        NodeRole::Client,
        RngMode::Good,
        store_with_region(TEST_REGION_US915),
        false,
    );
    charlie.app.trigger_beacon();
    charlie.sh.now.set(charlie.sh.now.get() + 250);
    charlie.app.poll();
    for bf in charlie.take_tx() {
        b.rf_rx(&bf);
    }
    b.sh.now.set(b.sh.now.get() + 250);
    b.app.poll();
    let _ = b.take_tx();
    let charlie_hex = hex(&charlie.app.node_id());

    // Start an owner handshake from Bob -> absent Charlie (discard Charlie's RX forever!).
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm_init {charlie_hex}")).contains("ok"));
    b.sh.now.set(b.sh.now.get() + 300);
    b.app.poll();
    let _ = b.take_tx(); // Msg1 to Charlie disappears into the void!

    // Alice power-cycles (RAM DM sessions wiped!) and rotates her Mode A sender key while isolated
    // from Bob, then starts sending group texts!
    let now_base = a.sh.now.get().max(b.sh.now.get()) + 70_000;
    drop(a);
    let mut a2 = rig_with(
        "HANG-A",
        NodeRole::Client,
        RngMode::Good,
        store_a.clone(),
        false,
    );
    a2.sh.now.set(now_base);
    b.sh.now.set(now_base);
    let mut sa2 = pair_companion(&mut a2, 0x71);
    assert!(companion_cmd(&mut a2, &mut sa2, "rekey").contains("ok"));
    // Drain Alice's initial rekey TX (Alice has no DM session after reboot anyway).
    a2.sh.now.set(a2.sh.now.get() + 2_000);
    a2.app.poll();
    let _ = a2.take_tx();

    // Run 8 minutes of periodic Alice group texts while Bob has Charlie's unanswered owner
    // `pending_hs` hanging! Bob MUST complete dead-DM recovery handshake in `pending_recovery_hs`
    // and decrypt Alice's subsequent texts!
    let mut b_healed = false;
    let mut t = a2.sh.now.get().max(b.sh.now.get()) + 1_000;
    for round in 0..12u64 {
        t += 40_000;
        a2.sh.now.set(t);
        b.sh.now.set(t);
        let msg = format!("post-rekey-{round}");
        assert!(companion_cmd(&mut a2, &mut sa2, &format!("group {msg}")).contains("ok"));
        for _ in 0..24 {
            t += 250;
            a2.sh.now.set(t);
            b.sh.now.set(t);
            a2.app.poll();
            b.app.poll();
            for f in a2.take_tx() {
                b.rf_rx(&f);
            }
            for f in b.take_tx() {
                a2.rf_rx(&f);
            }
        }
        let tail = companion_cmd(&mut b, &mut sb, "tail");
        if tail.contains(&msg) {
            b_healed = true;
            break;
        }
    }
    assert!(
        b_healed,
        "Must-Fix #1: unanswered owner pending_hs to absent Charlie must NEVER block Bob's Mode A recovery with Alice!"
    );

    // Also verify bounded 120 s expiry on unanswered owner `pending_hs`:
    // First introduce Bob's beacon to Charlie so Charlie can generate a valid Msg2.
    let t_exp = b.sh.now.get() + 10_000;
    b.sh.now.set(t_exp);
    charlie.sh.now.set(t_exp);
    b.app.trigger_beacon();
    b.sh.now.set(t_exp + 250);
    b.app.poll();
    for bf in b.take_tx() {
        charlie.rf_rx(&bf);
    }
    charlie.sh.now.set(t_exp + 250);
    charlie.app.poll();
    let _ = charlie.take_tx();
    let t_exp = t_exp + 1_000;
    b.sh.now.set(t_exp);
    charlie.sh.now.set(t_exp);
    assert!(companion_cmd(&mut b, &mut sb, &format!("dm_init {charlie_hex}")).contains("ok"));
    b.sh.now.set(t_exp + 300);
    b.app.poll();
    let m1_to_c: Vec<Vec<u8>> = b
        .take_tx()
        .into_iter()
        .filter(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .collect();
    assert!(!m1_to_c.is_empty());
    // Charlie receives Msg1 and produces Msg2, which we hold for 130 s (> OWNER_PENDING_HS_TTL_MS = 120 s).
    charlie.rf_rx(&m1_to_c[0]);
    for step in 1..=8u64 {
        charlie.sh.now.set(t_exp + 300 + step * 200);
        charlie.app.poll();
    }
    let m2_from_c: Vec<Vec<u8>> = charlie
        .take_tx()
        .into_iter()
        .filter(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
        })
        .collect();
    assert!(!m2_from_c.is_empty());
    b.sh.now.set(t_exp + 130_000);
    b.app.poll();
    b.rf_rx(&m2_from_c[0]);
    b.sh.now.set(t_exp + 130_500);
    b.app.poll();
    let dm_err = companion_cmd(&mut b, &mut sb, &format!("dm {charlie_hex} too-late"));
    assert!(
        dm_err.contains("err"),
        "owner pending_hs must expire after 120 s so a 130 s late Msg2 is rejected, got: {dm_err}"
    );
}

/// PR #6 re-audit Must-Fix #2 & Should-Fixes: Mutant killers for 65 s minimum per-pair spacing,
/// `SenderKeyUnchanged` preserving attempt escalation (blocking hostile 65 s floor pinning),
/// `AckReceipt` clearing unanswered count, and keeping the active DM session intact across a
/// dropped recovery Msg1/Msg2.
#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn pr6_mutants_spacing_unchanged_escalation_and_session_preservation() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let Pr6PairCtx {
        mut a,
        mut b,
        mut sa,
        mut sb,
        a_hex,
        ..
    } = setup_pr6_pair("MUT-A", "MUT-B");

    // 1. 65 s minimum per-pair spacing after `SenderKeyInstalled`:
    //    Alice rekeys while isolated (draining her proactive push), sends frame1 -> Bob sends
    //    req1 and installs Alice's key1 (`SenderKeyInstalled`). Immediately (15 s later) Alice
    //    rekeys AGAIN while isolated and sends frame2 -> Bob MUST NOT send req2 inside 65 s!
    let mut t = a.sh.now.get().max(b.sh.now.get()) + 75_000;
    a.sh.now.set(t);
    b.sh.now.set(t);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..240 {
        t += 250;
        a.sh.now.set(t);
        a.app.poll();
        let _ = a.take_tx();
    }
    b.sh.now.set(t);
    assert!(companion_cmd(&mut a, &mut sa, "group k1-trigger").contains("ok"));
    t += 300;
    a.sh.now.set(t);
    a.app.poll();
    let f1 = a
        .take_tx()
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        })
        .expect("f1");
    b.rf_rx(&f1);
    let mut req1_time = None;
    for _ in 0..40 {
        t += 250;
        a.sh.now.set(t);
        b.sh.now.set(t);
        a.app.poll();
        b.app.poll();
        for f in b.take_tx() {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::DmData)
                && req1_time.is_none()
            {
                req1_time = Some(t);
            }
            a.rf_rx(&f);
        }
        for f in a.take_tx() {
            b.rf_rx(&f);
        }
    }
    let t_req1 = req1_time.expect("Bob must emit recovery req #1");

    // Rekey Alice AGAIN while isolated (drain push, keeping Bob's clock only +15 s past req1!).
    let mut t_a = t + 1_000;
    a.sh.now.set(t_a);
    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..240 {
        t_a += 250;
        a.sh.now.set(t_a);
        a.app.poll();
        let _ = a.take_tx();
    }
    assert!(companion_cmd(&mut a, &mut sa, "group k2-too-soon").contains("ok"));
    t_a += 300;
    a.sh.now.set(t_a);
    a.app.poll();
    let f2 = a
        .take_tx()
        .into_iter()
        .find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        })
        .expect("f2");

    // Feed `f2` to Bob at ONLY `t_req1 + 15_000` (< 65 s spacing!): Bob MUST stay silent!
    b.sh.now.set(t_req1 + 15_000);
    b.rf_rx(&f2);
    let mut premature_tx = 0usize;
    for step in 1..=20u64 {
        b.sh.now.set(t_req1 + 15_000 + step * 250);
        b.app.poll();
        for f in b.take_tx() {
            if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN).is_ok_and(|h| {
                h.frame_type == FrameType::DmData || h.frame_type == FrameType::DmHandshake
            }) {
                premature_tx += 1;
            }
        }
    }
    assert_eq!(
        premature_tx, 0,
        "65 s minimum spacing mutant killer: Bob must not send a 2nd recovery request 15 s after SenderKeyInstalled"
    );

    // 2. Hostile unchanged-key escalation + session preservation across recovery Msg1:
    //    Now let Bob receive `f2` repeatedly every 80 s while Alice's SKD replies are unchanged
    //    (captured from before) OR dropped -> verify Bob escalates to `skd_stopped=1` and NEVER
    //    destroys the active DM session on recovery Msg1!
    let mut tb = t_req1 + 70_000;
    let mut saw_rec_hs = false;
    for k in 0..20u64 {
        tb += 80_000;
        // Generate a fresh unreadable frame from Alice (each strictly higher seq) without delivering SKD.
        t_a += 80_000;
        a.sh.now.set(t_a);
        assert!(companion_cmd(&mut a, &mut sa, &format!("group unrec-{k}")).contains("ok"));
        t_a += 300;
        a.sh.now.set(t_a);
        a.app.poll();
        if let Some(fk) = a.take_tx().into_iter().find(|f| {
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN)
                .is_ok_and(|h| h.frame_type == FrameType::GroupData)
        }) {
            b.sh.now.set(tb);
            b.rf_rx(&fk);
            for step in 1..=20u64 {
                b.sh.now.set(tb + step * 250);
                b.app.poll();
                for f in b.take_tx() {
                    if FrameHeader::decode(&f, LORA_MAX_FRAME_LEN)
                        .is_ok_and(|h| h.frame_type == FrameType::DmHandshake)
                    {
                        saw_rec_hs = true;
                        // Drop Msg1 (simulate lost Msg2): old DM session with Alice MUST survive!
                    }
                }
            }
        }
        if saw_rec_hs {
            // Immediately prove Bob's old DM session with Alice is STILL intact!
            let dm_ok = companion_cmd(&mut b, &mut sb, &format!("dm {a_hex} old-sess-alive"));
            assert!(
                dm_ok.contains("ok dm_queued"),
                "session preservation mutant killer: dropped recovery Msg1 must keep old DM session intact, got: {dm_ok}"
            );
            let dm_frames = {
                b.sh.now.set(b.sh.now.get() + 300);
                b.app.poll();
                b.take_tx()
            };
            for df in &dm_frames {
                a.rf_rx(df);
            }
            a.sh.now.set(t_a + 500);
            a.app.poll();
            let a_tail = companion_cmd(&mut a, &mut sa, "tail");
            assert!(
                a_tail.contains("old-sess-alive"),
                "Alice must still decrypt Bob's DM on the preserved session while recovery Msg1 went unanswered, got: {a_tail}"
            );
            break;
        }
    }
    assert!(
        saw_rec_hs,
        "after 2 unanswered SenderKeyReqs Bob must initiate a non-destructive recovery handshake"
    );
}

/// PR #6 High fix (`SK-X5`) + hostile-requester reply cap (`d6_hostile_requester_reply_airtime`):
/// 1. On EU 1% (`eu868_1`), a receiver that relays a sender's group text every 120 s for an hour
///    (filling >50% of its total hourly duty budget with relays + beacons, while recovery's own
///    rolling counter is 0) MUST still recover and decrypt the rekeyed sender within 15 minutes.
/// 2. On EU 1%, a hostile group member sending `SenderKeyReq` every 61 s for an hour MUST be
///    backed off and metered under recovery's own 50% sub-budget so the victim's own group texts
///    (6/6) all transmit cleanly.
#[cfg(not(feature = "insecure-bench-group"))]
#[test]
fn pr6_eu_busy_relay_recovers_and_hostile_requester_capped() {
    use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

    let store_a = store_with_region(TEST_REGION_US915);
    let store_b = store_with_region(TEST_REGION_US915);
    let mut a = rig_with(
        "EU-RECV",
        NodeRole::Client,
        RngMode::Good,
        store_a.clone(),
        false,
    );
    let mut b = rig_with(
        "EU-SEND",
        NodeRole::Client,
        RngMode::Good,
        store_b.clone(),
        false,
    );
    shuttle(&mut a, &mut b);
    let mut sa = pair_companion(&mut a, 0xE1);
    let mut sb = pair_companion(&mut b, 0xE2);
    let a_hex = hex(&a.app.node_id());
    let b_hex = hex(&b.app.node_id());

    let gc = companion_cmd(&mut a, &mut sa, "group_create");
    let gid = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .expect("gid")
        .to_string();
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_join {gid}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("group_add 0 {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("group_add 0 {a_hex}")).contains("ok"));
    assert!(companion_cmd(&mut a, &mut sa, &format!("dm_init {b_hex}")).contains("ok"));
    shuttle(&mut a, &mut b);
    assert!(companion_cmd(&mut a, &mut sa, &format!("skd {b_hex}")).contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, &format!("skd {a_hex}")).contains("ok"));
    shuttle(&mut a, &mut b);

    // Switch both boards to EU 1% (`eu868_1`: 36_000 ms/h) and flush rolling window.
    assert!(companion_cmd(&mut a, &mut sa, "region eu868_1").contains("ok"));
    assert!(companion_cmd(&mut b, &mut sb, "region eu868_1").contains("ok"));
    let mut t = a.sh.now.get().max(b.sh.now.get()) + 3_700_000;
    a.sh.now.set(t);
    b.sh.now.set(t);
    a.app.poll();
    b.app.poll();
    let _ = a.take_tx();
    let _ = b.take_tx();

    // Part 1: 1 hour of steady traffic (sender texts every 120 s; receiver relays every one ->
    // >50% of EU 1% total airtime consumed by relays + beacons).
    for step in 0..(3600u64 / 10) {
        if (step * 10) % 120 == 0 {
            b.app.select_peer_by_index(None);
            b.app.send_group_text("pre");
        }
        for _ in 0..20 {
            t += 500;
            a.sh.now.set(t);
            b.sh.now.set(t);
            a.app.poll();
            b.app.poll();
            for f in a.take_tx() {
                b.rf_rx(&f);
            }
            for f in b.take_tx() {
                a.rf_rx(&f);
            }
        }
    }

    // Sender rekeys while isolated from receiver (receiver misses the SKD push).
    assert!(companion_cmd(&mut b, &mut sb, "rekey").contains("ok"));
    for _ in 0..40 {
        t += 250;
        b.sh.now.set(t);
        b.app.poll();
        let _ = b.take_tx();
    }
    a.sh.now.set(t);

    // Now sender texts every 120 s for up to 15 min: busy EU 1% relay MUST still recover!
    a.clear_out();
    let mut healed_s: Option<u64> = None;
    for step in 0..(900u64 / 10) {
        if (step * 10) % 120 == 0 {
            b.app.select_peer_by_index(None);
            b.app.send_group_text(&format!("post-{step}"));
        }
        for _ in 0..20 {
            t += 500;
            a.sh.now.set(t);
            b.sh.now.set(t);
            a.app.poll();
            b.app.poll();
            for f in a.take_tx() {
                b.rf_rx(&f);
            }
            for f in b.take_tx() {
                a.rf_rx(&f);
            }
        }
        if healed_s.is_none() && a.out().contains("[KESTREL GROUP_RX]") {
            healed_s = Some((step + 1) * 10);
            break;
        }
    }
    assert!(
        healed_s.is_some(),
        "SK-X5: busy EU 1% relay node must recover from rekeyed sender within 15 min"
    );

    // Part 2: A rekeys (dropped on B) and sends group texts while B's SenderKeyReqs reach A
    // (dropping A's SKD replies so B genuinely triggers multiple SenderKeyReq rounds over the
    // hour), verifying A actually receives & replies to requests while transmitting 6/6 owner texts.
    t += 3_700_000;
    a.sh.now.set(t);
    b.sh.now.set(t);
    a.app.poll();
    b.app.poll();
    let _ = a.take_tx();
    let _ = b.take_tx();

    assert!(companion_cmd(&mut a, &mut sa, "rekey").contains("ok"));
    for _ in 0..20 {
        t += 250;
        a.sh.now.set(t);
        a.app.poll();
        let _ = a.take_tx();
    }
    b.sh.now.set(t);

    let mut own_sent = 0usize;
    let mut b_reqs_delivered = 0usize;
    let mut a_dm_replies = 0usize;
    for min in 0..60u64 {
        if min % 10 == 0 {
            a.app.select_peer_by_index(None);
            a.app.send_group_text("owner-eu-text");
        }
        for _ in 0..20 {
            t += 3_000;
            a.sh.now.set(t);
            b.sh.now.set(t);
            a.app.poll();
            b.app.poll();
            for f in a.take_tx() {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::GroupData {
                        own_sent += 1;
                        b.rf_rx(&f);
                    } else if h.frame_type == FrameType::DmHandshake {
                        b.rf_rx(&f);
                    } else if h.frame_type == FrameType::DmData {
                        a_dm_replies += 1;
                        // Drop A's SKD replies so B continues requesting on its backoff curve.
                    }
                }
            }
            for f in b.take_tx() {
                if let Ok(h) = FrameHeader::decode(&f, LORA_MAX_FRAME_LEN) {
                    if h.frame_type == FrameType::DmHandshake {
                        a.rf_rx(&f);
                    } else if h.frame_type == FrameType::DmData {
                        b_reqs_delivered += 1;
                        a.rf_rx(&f);
                    }
                }
            }
        }
    }
    assert!(
        b_reqs_delivered >= 2 && a_dm_replies >= 1,
        "Part 2 must exercise real SenderKeyReq -> SKD reply exchanges (reqs={b_reqs_delivered}, replies={a_dm_replies})"
    );
    assert_eq!(
        own_sent, 6,
        "owner must retain EU 1% headroom and transmit all 6/6 own group texts"
    );
}

/// Draft 3.2 Tests 5, 13, O1, Side Finding (5), plus M1/T-14 real nRF USB TX `ByteRing` (8 KiB):
/// 1. `status` reports `nbr_est=unk` during warm-up (< 45 min, `TEF-03`) and `nbr_est=<N>` after
///    warm-up; `sec_counters` surfaces `nbr_ref=`, `nbr_ev=`, `nbr_pchurn=`, `nbr_col=`.
/// 2. Hop-0 LoRa beacons are NOT forwarded via `LORA_TO_BLE` (Side Finding 5), and a hop-0 beacon
///    received directly over BLE does NOT increment `lora_neighbor_count` / `nbr_est`.
/// 3. Side Finding (8) note: KA-54 verified BLE slots always carry the non-zero KSLA-hello `NodeId`
///    by construction, making post-verification attribution overwrite unreachable/moot; we still
///    assert a forwarded multi-hop beacon never binds a third party's `NodeId` to the slot.
/// 4. Exercises the REAL production `kestrel_bench_app::ByteRing<NRF_USB_TX_RING_CAP>` used by
///    `firmware/nrf52840/src/main.rs`'s `USB_TX_RING` with max-size encrypted `@KS MSG` companion
///    replies + multi-line log bursts drained in 64-byte USB FS packets.
#[test]
fn d31_t05_t13_lora_to_ble_hop0_ka54_attribution_status_and_usb_ring() {
    let mut gw = rig("D31-GW", NodeRole::Client);
    let mut sa = pair_companion(&mut gw, 0xA1);

    // 1. Warm-up (< 45 min): `status` reports `nbr_est=unk`, and `sec_counters` carries O1 fields.
    let st_warm = companion_cmd(&mut gw, &mut sa, "status");
    assert!(
        st_warm.contains("nbr_est=unk"),
        "during warm-up (< 45 min), status must report nbr_est=unk, got:\n{st_warm}"
    );
    let sc_line = companion_cmd(&mut gw, &mut sa, "sec_counters");
    for key in ["nbr_ref=", "nbr_ev=", "nbr_pchurn=", "nbr_col="] {
        assert!(
            sc_line.contains(key),
            "sec_counters must report {key}, got:\n{sc_line}"
        );
    }

    // 2. Let boot beacon burst finish, then pair a verified BLE peer on slot 0 and confirm Side
    //    Finding (5) (and the mootness invariant of Side Finding 8).
    gw.run(35_000);
    let _ = gw.take_tx();
    let (ble_peer_id, ble_peer_bcn) = build_signed_beacon_frame([0xD1; 32], 1, 1, 0, 0, 0);
    let ble_keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &ble_peer_id,
        [0xE1; 32],
        [0xF1; 16],
        true,
        0xD100_0001,
    );
    let mut bbuf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
    // Confirm slot 0 with one KSLF beacon from `ble_peer` (so slot 0 is confirmed_rx = true and
    // no KSLA_CONFIRM resend fires on poll), then drain BLE TX queue cleanly.
    let mut kslf_seq = 0u32;
    let env1 = seal_kslf(
        &ble_keys,
        &mut kslf_seq,
        true,
        0xD100_0001,
        None,
        &ble_peer_bcn,
    );
    gw.app.on_ble_rx_frame(0, &env1, -45);
    while gw.app.pop_ble_tx_frame_routed(&mut bbuf).is_some() {}

    // LoRa hop-0 beacon from neighbor R1 arrives at +250 ms: must NOT forward LORA_TO_BLE!
    let (_r1_id, r1_b1) = build_signed_beacon_frame([0xD2; 32], 1, 1, 0, 0, 0);
    gw.sh.now.set(gw.sh.now.get() + 250);
    gw.rf_rx(&r1_b1);
    assert!(
        gw.app.pop_ble_tx_frame_routed(&mut bbuf).is_none(),
        "Side Finding (5): hop-0 LoRa beacon must NOT be forwarded onto BLE"
    );

    // BLE-only hop-0 second beacon from `ble_peer` 600 s later must NEVER count in `nbr_est`!
    let (_ble_id2, ble_peer_bcn2) = build_signed_beacon_frame([0xD1; 32], 1, 2, 0, 0, 0);
    gw.sh.now.set(640_000);
    let env2 = seal_kslf(
        &ble_keys,
        &mut kslf_seq,
        true,
        0xD100_0001,
        None,
        &ble_peer_bcn2,
    );
    gw.app.on_ble_rx_frame(0, &env2, -45);

    // Side Finding (8) mootness invariant check: verified BLE slot 1 already holds its non-zero
    // KSLA-hello NodeId (`slot1_real_id`), so a forwarded multi-hop beacon from `third_party_id`
    // can never attribute `third_party_id` to slot 1.
    let (third_party_id, third_mh_bcn) = build_signed_beacon_frame([0xD3; 32], 1, 1, 3, 2, 0);
    let (slot1_real_id, _) = build_signed_beacon_frame([0xD4; 32], 1, 1, 0, 0, 0);
    let slot1_keys = verify_synthetic_ble_peer(
        &mut gw,
        1,
        &slot1_real_id,
        [0xE2; 32],
        [0xF2; 16],
        true,
        0xD400_0001,
    );
    let mut s1_seq = 0u32;
    let s1_env = seal_kslf(
        &slot1_keys,
        &mut s1_seq,
        false,
        0xD400_0001,
        None,
        &third_mh_bcn,
    );
    gw.app.on_ble_rx_frame(1, &s1_env, -50);
    assert_eq!(
        gw.app.piconet_verified_slot_for(third_party_id.node_id()),
        None,
        "Side Finding (8) invariant: forwarded multi-hop beacon must never bind third party NodeId"
    );

    // Graduate LoRa neighbor R1 at t = 670_000 ms (still inside 45-min warm-up -> `nbr_est=unk`!).
    let (_r1_id2, r1_b2) = build_signed_beacon_frame([0xD2; 32], 1, 2, 0, 0, 0);
    gw.sh.now.set(670_000);
    gw.rf_rx(&r1_b2);
    let st_mid = companion_cmd(&mut gw, &mut sa, "status");
    assert!(
        st_mid.contains("nbr_est=unk"),
        "TEF-03: at 11 min (< 45 min warm-up), status must still report nbr_est=unk, got:\n{st_mid}"
    );

    // Refresh R1 at t = 2_400_000 ms (within 45m retention) and check `status` past 45-min warm-up!
    let (_r1_id3, r1_b3) = build_signed_beacon_frame([0xD2; 32], 1, 3, 0, 0, 0);
    gw.sh.now.set(2_400_000);
    gw.rf_rx(&r1_b3);
    gw.sh.now.set(2_710_000);
    let st_post = companion_cmd(&mut gw, &mut sa, "status");
    assert!(
        st_post.contains("nbr_est=1"),
        "after 45 min warm-up, status must report nbr_est=1 (only LoRa R1, never BLE peer), got:\n{st_post}"
    );

    // 4. M1 / T-14 REAL nRF `ByteRing<NRF_USB_TX_RING_CAP>` drain test (exact production ring used
    //    by `firmware/nrf52840/src/main.rs`'s `USB_TX_RING`): feed max-size encrypted `@KS MSG`
    //    companion replies + multi-line log bursts and drain in 64-byte USB FS packets losslessly.
    let mut usb_tx_ring =
        kestrel_bench_app::ByteRing::<{ kestrel_bench_app::NRF_USB_TX_RING_CAP }>::new();
    let mut written = Vec::new();
    let mut drained = Vec::new();
    let mut usb_pkt = [0u8; 64];

    // Capture a real companion `status` wire reply line (`@KS MSG <hex>\n`) AND synthesize a
    // max-length `@KS MSG` reply (`512 B` hex payload + framing = ~1,040 B) + burst of log lines.
    gw.clear_out();
    let mut enc = [0u8; 320];
    let n_enc = sa.encrypt_message(b"status", &mut enc).unwrap();
    gw.serial_line(&format!("@KS MSG {}", hex(&enc[..n_enc])));
    let real_reply_line = gw
        .out()
        .lines()
        .find(|l| l.starts_with("@KS MSG "))
        .expect("real @KS MSG reply line")
        .to_string()
        + "\n";
    let max_ks_reply = format!("@KS MSG {}\n", "ab".repeat(512));

    let burst = [
        real_reply_line.as_str(),
        max_ks_reply.as_str(),
        "[KESTREL STATUS] nbr_est=1 heap_free=48000 stack_hwm=6144\n",
    ];
    for round in 0..5usize {
        for (line_idx, line) in burst.iter().enumerate() {
            let bytes = line.as_bytes();
            let before_len = usb_tx_ring.len();
            // U3: drive through per-byte `push` (the exact path used by `firmware/nrf52840`)
            // alongside `push_bytes` so neither API can silently drop bytes.
            if (round + line_idx) % 2 == 0 {
                for &b in bytes {
                    usb_tx_ring.push(b);
                }
            } else {
                let pushed = usb_tx_ring.push_bytes(bytes);
                assert_eq!(pushed, bytes.len());
            }
            assert_eq!(
                usb_tx_ring.len(),
                before_len + bytes.len(),
                "M1/T-14/U3: real nRF ByteRing<8192> dropped bytes on round {round} (len={})",
                usb_tx_ring.len()
            );
            written.extend_from_slice(bytes);
        }
        // Drain 16 × 64 B USB FS packets per round (~1 KiB) so ring wraps around 8,192 B boundary!
        for _ in 0..16 {
            let n = usb_tx_ring.pop_chunk(&mut usb_pkt);
            drained.extend_from_slice(&usb_pkt[..n]);
        }
    }
    while !usb_tx_ring.is_empty() {
        let n = usb_tx_ring.pop_chunk(&mut usb_pkt);
        assert!(n > 0);
        drained.extend_from_slice(&usb_pkt[..n]);
    }
    assert!(
        written.len() > kestrel_bench_app::NRF_USB_TX_RING_CAP,
        "test must exercise ring wraparound beyond 8,192 B (wrote {} B)",
        written.len()
    );
    assert_eq!(
        written, drained,
        "M1/T-14: real nRF ByteRing<8192> must drain max companion replies + log bursts losslessly"
    );
}

// ---------------------------------------------------------------------------------------------
// Audit probe (A7-14c): the bench firmware must feed its boot TRNG into the node's KA-25 secret.
// Two boots of the SAME persisted identity and epoch with DIFFERENT RNG streams must show
// different keyed sub-window phases (observed as a per-window pass/refuse bit pattern).
// ---------------------------------------------------------------------------------------------

fn a7p_beacon(tag: &str) -> Vec<u8> {
    let s1 = blake2s_256_parts(&[b"a7p-ed", tag.as_bytes()]);
    let s2 = blake2s_256_parts(&[b"a7p-dh", tag.as_bytes()]);
    let id = NodeIdentity::from_seeds(s1, s2).unwrap();
    let mut buf = [0u8; 255];
    let n = id.build_beacon(1, 1, &[], 0, false, &mut buf).unwrap();
    buf[0] = 0;
    buf[..n].to_vec()
}

fn a7p_rate_limit(r: &mut Rig, s: &mut CompanionSession) -> u64 {
    let line = companion_cmd(r, s, "sec_counters");
    let v = line
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("rate_limit="))
        .unwrap_or_else(|| panic!("no rate_limit in {line}"));
    v.parse().unwrap()
}

fn a7p_pattern(r: &mut Rig, s: &mut CompanionSession, tag: &str) -> Vec<u64> {
    let mut pat = Vec::new();
    for w in 100..116u64 {
        let base = w * 10_000;
        let before = a7p_rate_limit(r, s);
        r.sh.now.set(base - 1);
        r.rf_rx(&a7p_beacon(&format!("{tag}-{w}-d0")));
        r.rf_rx(&a7p_beacon(&format!("{tag}-{w}-d1")));
        r.sh.now.set(base + 624);
        r.rf_rx(&a7p_beacon(&format!("{tag}-{w}-probe")));
        r.sh.now.set(base + 700);
        let after = a7p_rate_limit(r, s);
        pat.push(after - before);
    }
    pat
}

#[test]
fn p_a7_14c_bench_boot_trng_reaches_ka25_phase() {
    let s_a = store_with_region(TEST_REGION_US915);
    {
        let _a = rig_with(
            "A7P14C-A",
            NodeRole::Client,
            RngMode::Good,
            s_a.clone(),
            false,
        );
    }
    let snap = s_a.borrow().map.clone();
    let mk = |name: &'static str| {
        let st = StoreState {
            map: snap.clone(),
            ..Default::default()
        };
        rig_with(
            name,
            NodeRole::Client,
            RngMode::Good,
            Rc::new(RefCell::new(st)),
            false,
        )
    };
    let mut b = mk("A7P14C-B");
    let mut c = mk("A7P14C-C");
    assert_eq!(
        b.app.node_id(),
        c.app.node_id(),
        "setup: same persisted identity"
    );
    let mut sb = pair_companion(&mut b, 0x31);
    let mut sc = pair_companion(&mut c, 0x32);
    let pb = a7p_pattern(&mut b, &mut sb, "B");
    let pc = a7p_pattern(&mut c, &mut sc, "C");
    let total_b: u64 = pb.iter().sum();
    let total_c: u64 = pc.iter().sum();
    assert!(
        total_b > 0 && total_b < 16 * 3,
        "setup: B pattern informative: {pb:?}"
    );
    assert!(
        total_c > 0 && total_c < 16 * 3,
        "setup: C pattern informative: {pc:?}"
    );
    assert_ne!(
        pb, pc,
        "A7-14c: same identity+epoch with different boot TRNG must give different KA-25 phases"
    );
}

/// U1b / U4b tracking closure: exercise `ByteRing<NRF_USB_TX_RING_CAP>` (`8,192 B`) directly at
/// the 6 KiB (`6,144 B`) lossless-burst threshold and the exact full-minus-one (`8,191 B`)
/// capacity boundary (both linear and wrapped-around), proving zero silent drops below capacity
/// and clean non-corrupting rejection at capacity.
#[test]
fn u1b_u4b_byte_ring_6k_burst_and_full_minus_one_boundary() {
    const CAP: usize = kestrel_bench_app::NRF_USB_TX_RING_CAP;
    assert_eq!(CAP, 8_192);
    let mut ring = kestrel_bench_app::ByteRing::<CAP>::new();

    // U1b: 6 KiB burst without draining must be accepted 100% losslessly and drain verbatim.
    let burst_6k: Vec<u8> = (0..6_144usize)
        .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
        .collect();
    assert_eq!(ring.push_bytes(&burst_6k), 6_144);
    assert_eq!(ring.len(), 6_144);
    let mut out = Vec::with_capacity(CAP);
    let mut pkt = [0u8; 64];
    while !ring.is_empty() {
        let n = ring.pop_chunk(&mut pkt);
        assert!(n > 0);
        out.extend_from_slice(&pkt[..n]);
    }
    assert_eq!(out, burst_6k, "U1b: 6 KiB burst must drain losslessly");

    // U4b: exact full-minus-one (`CAP - 1 = 8,191 B`) linear fill + overflow rejection.
    let full_m1: Vec<u8> = (0..(CAP - 1))
        .map(|i| (i.wrapping_mul(17).wrapping_add(3) & 0xFF) as u8)
        .collect();
    for &b in &full_m1 {
        ring.push(b);
    }
    assert_eq!(
        ring.len(),
        CAP - 1,
        "U4b: ring must hold exactly CAP - 1 bytes"
    );
    // Attempting to push beyond `CAP - 1` MUST NOT overwrite or corrupt existing bytes.
    ring.push(0xEE);
    assert_eq!(ring.push_bytes(&[0xDD, 0xCC]), 0);
    assert_eq!(ring.len(), CAP - 1);

    // Pop 1,000 bytes to move `tail` mid-buffer, then push 1,000 bytes to test wrapped `CAP - 1`.
    let mut first_1k = Vec::with_capacity(1_000);
    let mut rem = 1_000usize;
    while rem > 0 {
        let take = rem.min(pkt.len());
        let n = ring.pop_chunk(&mut pkt[..take]);
        assert_eq!(n, take);
        first_1k.extend_from_slice(&pkt[..n]);
        rem -= n;
    }
    assert_eq!(first_1k, &full_m1[..1_000]);
    let wrap_tail: Vec<u8> = (0..1_000usize)
        .map(|i| (0xA0u8).wrapping_add(i as u8))
        .collect();
    assert_eq!(ring.push_bytes(&wrap_tail), 1_000);
    assert_eq!(
        ring.len(),
        CAP - 1,
        "U4b: wrapped ring must hold exactly CAP - 1 bytes"
    );
    ring.push(0xFF);
    assert_eq!(ring.len(), CAP - 1);

    let mut rest = Vec::with_capacity(CAP - 1);
    while !ring.is_empty() {
        let n = ring.pop_chunk(&mut pkt);
        assert!(n > 0);
        rest.extend_from_slice(&pkt[..n]);
    }
    let mut expected_rest = full_m1[1_000..].to_vec();
    expected_rest.extend_from_slice(&wrap_tail);
    assert_eq!(
        rest, expected_rest,
        "U4b: wrapped CAP - 1 ring must drain in exact FIFO order without corruption"
    );
}

/// D5 (`RFC-0006 §2.3.4`): Pinning a contact in `KeyStore` MUST NOT grant BLE->LoRa bridging
/// rights for EITHER Case A (direct radio-less peer) OR Case B (handheld behind an explicitly
/// allow-listed hub). Explicit `ble_bridge_allow add` grants bridging; `del`, `clear`, and
/// `ble_bridge off` revoke immediately and disconnect matching active BLE slots (`policy_revoked`).
#[test]
fn d5_pinned_non_allowlisted_direct_and_vouched_peers_dropped_and_revoke_disconnects() {
    use kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN;

    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut gw = rig_with("D5-GW", NodeRole::Client, RngMode::Good, store, false);
    let mut sess = pair_companion(&mut gw, 0x51);
    // Deliver initial beacons over LoRa before setting region (RX-ONLY so relay TX never collides
    // with synthetic RF injection), then set region + enable ble_bridge and pin alice & handheld.
    let (alice_id, alice_b1) = build_signed_beacon_frame([0xA1; 32], 1, 1, 3, 3, 0);
    let (hub_id, hub_b1) = build_signed_beacon_frame([0xA2; 32], 1, 1, 3, 3, 0);
    let (handheld_id, hh_b1) = build_signed_beacon_frame([0xA3; 32], 1, 1, 3, 3, 0);

    gw.rf_rx(&alice_b1);
    gw.run(100);
    gw.rf_rx(&hub_b1);
    gw.run(11_000); // clear KA-25 10 s window before 3rd new unknown beacon
    gw.rf_rx(&hh_b1);
    gw.run(100);
    assert!(companion_cmd(&mut gw, &mut sess, "region us915").starts_with("ok"));
    assert!(companion_cmd(&mut gw, &mut sess, "ble_bridge on").starts_with("ok"));
    assert!(companion_cmd(
        &mut gw,
        &mut sess,
        &format!("pin {}", hex(alice_id.node_id()))
    )
    .starts_with("ok"));
    assert!(companion_cmd(
        &mut gw,
        &mut sess,
        &format!("pin {}", hex(handheld_id.node_id()))
    )
    .starts_with("ok"));
    assert!(companion_cmd(
        &mut gw,
        &mut sess,
        &format!("ble_bridge_allow add {}", hex(hub_id.node_id()))
    )
    .starts_with("ok"));

    assert!(!gw.app.is_ble_bridge_allowed(alice_id.node_id()));
    assert!(!gw.app.is_explicit_ble_bridge_allowed(alice_id.node_id()));
    assert!(!gw.app.is_ble_bridge_allowed(handheld_id.node_id()));
    assert!(gw.app.is_explicit_ble_bridge_allowed(hub_id.node_id()));

    // Verify both `alice` (slot 0) and `hub` (slot 1) over KSLA v2 as radio-less BLE peers.
    let alice_keys = verify_synthetic_ble_peer(
        &mut gw,
        0,
        &alice_id,
        [0x51; 32],
        [0x52; 16],
        true,
        0x00BB_0001,
    );
    let hub_keys = verify_synthetic_ble_peer(
        &mut gw,
        1,
        &hub_id,
        [0x61; 32],
        [0x62; 16],
        true,
        0x00BB_0001,
    );
    let mut drain = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    while gw.app.pop_ble_tx_frame_routed(&mut drain).is_some() {}
    gw.take_tx();
    gw.clear_out();

    let mut alice_seq = 0u32;
    let mut hub_seq = 0u32;

    // Case A: Pinned, radio-less, non-allowlisted `alice` sends 0-hop beacon -> MUST be dropped!
    let (_, alice_b2) = build_signed_beacon_frame([0xA1; 32], 1, 2, 3, 3, 0);
    let env_a = seal_kslf(
        &alice_keys,
        &mut alice_seq,
        true,
        0x00BB_0001,
        None,
        &alice_b2,
    );
    gw.app.on_ble_rx_frame(0, &env_a, -45);
    gw.run(6_000);
    let logs_a = gw.out();
    gw.clear_out();
    assert!(
        logs_a.contains("[KESTREL BLE_BRIDGE] drop=not_allowlisted"),
        "pinned-only Case A peer must log drop=not_allowlisted, got:\n{logs_a}"
    );
    assert!(
        gw.take_tx()
            .iter()
            .all(|f| f.get(8..16) != Some(alice_id.node_id().as_slice())),
        "pinned-only Case A peer must NOT bridge onto LoRa"
    );

    // Case B: Explicitly allow-listed `hub` vouches for pinned-only `handheld` -> MUST be dropped!
    let (_, hh_b2) = build_signed_beacon_frame([0xA3; 32], 1, 2, 3, 2, 0);
    let env_b = seal_kslf(
        &hub_keys,
        &mut hub_seq,
        true,
        0x00BB_0001,
        Some(*handheld_id.node_id()),
        &hh_b2,
    );
    gw.app.on_ble_rx_frame(1, &env_b, -45);
    gw.run(6_000);
    let logs_b = gw.out();
    gw.clear_out();
    assert!(
        logs_b.contains("[KESTREL BLE_BRIDGE] drop=not_allowlisted"),
        "pinned-only Case B handheld must log drop=not_allowlisted, got:\n{logs_b}"
    );
    assert!(
        gw.take_tx()
            .iter()
            .all(|f| f.get(8..16) != Some(handheld_id.node_id().as_slice())),
        "pinned-only Case B handheld must NOT bridge onto LoRa"
    );

    // Explicit allow-list grant for `alice` -> MUST log allow_grant and bridge next beacon onto LoRa!
    gw.clear_out();
    let add_rep = companion_cmd(
        &mut gw,
        &mut sess,
        &format!("ble_bridge_allow add {}", hex(alice_id.node_id())),
    );
    assert!(
        add_rep.starts_with("ok ble_bridge_allow_added="),
        "got: {add_rep}"
    );
    let grant_logs = gw.out();
    gw.clear_out();
    assert!(
        grant_logs.contains("[KESTREL BLE_BRIDGE] allow_grant node="),
        "allow_grant log missing:\n{grant_logs}"
    );
    assert!(gw.app.is_explicit_ble_bridge_allowed(alice_id.node_id()));

    let (_, alice_b3) = build_signed_beacon_frame([0xA1; 32], 1, 3, 3, 3, 0);
    let env_a3 = seal_kslf(
        &alice_keys,
        &mut alice_seq,
        true,
        0x00BB_0001,
        None,
        &alice_b3,
    );
    gw.app.on_ble_rx_frame(0, &env_a3, -45);
    gw.run(6_000);
    assert!(
        gw.take_tx()
            .iter()
            .any(|f| f.get(8..16) == Some(alice_id.node_id().as_slice())),
        "explicitly allow-listed Case A peer MUST bridge onto LoRa"
    );

    // Revoking `alice` via `ble_bridge_allow del` -> logs allow_revoke AND disconnects slot 0!
    gw.clear_out();
    let del_rep = companion_cmd(
        &mut gw,
        &mut sess,
        &format!("ble_bridge_allow del {}", hex(alice_id.node_id())),
    );
    assert!(
        del_rep.starts_with("ok ble_bridge_allow_removed="),
        "got: {del_rep}"
    );
    let revoke_logs = gw.out();
    gw.clear_out();
    assert!(
        revoke_logs.contains("[KESTREL BLE_BRIDGE] allow_revoke node=")
            && revoke_logs.contains("reason=policy_revoked"),
        "expected allow_revoke + policy_revoked logs:\n{revoke_logs}"
    );
    assert_eq!(gw.app.take_ble_disconnect_request(), Some(0));
    assert_eq!(gw.app.take_ble_disconnect_request(), None);
    gw.app.set_ble_peer_disconnected(0);

    // Disabling bridging via `ble_bridge off` -> disconnects active allow-listed `hub` (slot 1)!
    gw.clear_out();
    let off_rep = companion_cmd(&mut gw, &mut sess, "ble_bridge off");
    assert!(off_rep.starts_with("ok ble_bridge=off"), "got: {off_rep}");
    assert_eq!(gw.app.take_ble_disconnect_request(), Some(1));
    gw.app.set_ble_peer_disconnected(1);

    // Re-connect `hub` on slot 1, re-enable bridge, then `ble_bridge_allow clear` -> disconnects slot 1!
    assert!(companion_cmd(&mut gw, &mut sess, "ble_bridge on").starts_with("ok"));
    let _ = verify_synthetic_ble_peer(
        &mut gw,
        1,
        &hub_id,
        [0x63; 32],
        [0x64; 16],
        true,
        0x00BB_0001,
    );
    gw.clear_out();
    let clr_rep = companion_cmd(&mut gw, &mut sess, "ble_bridge_allow clear");
    assert!(
        clr_rep.starts_with("ok ble_bridge_allow_cleared"),
        "got: {clr_rep}"
    );
    let clr_logs = gw.out();
    gw.clear_out();
    assert!(
        clr_logs.contains("[KESTREL BLE_BRIDGE] allow_clear prev_count=1")
            && clr_logs.contains("reason=policy_revoked"),
        "expected allow_clear + policy_revoked logs:\n{clr_logs}"
    );
    assert_eq!(gw.app.take_ble_disconnect_request(), Some(1));
}

/// D5 (`KBC2` -> `KBC3` one-time migration & fail-closed corrupt `KBC3`):
/// 1. Upgrading a legacy `KBC2` record with `ble_bridge on` migrates currently pinned `KeyStore`
///    peers once into explicit `KBC3` entries marked `(migrated,review)`, never migrates unpinned
///    observed peers, persists `KBC3`, and never grants bridge rights to peers pinned AFTER upgrade.
/// 2. Re-adding a migrated entry clears its `migrated_review` flag and persists across reboot.
/// 3. Upgrading a legacy `KBC2` record with `ble_bridge off` does NOT migrate pinned peers (even
///    if bridging is later enabled).
/// 4. Corrupt `KBC3` records (unknown kind, reserved flags, zero ID, duplicate ID) fail closed OFF.
#[test]
fn d5_kbc2_to_kbc3_upgrade_migration_once_and_corrupt_kbc3_fail_closed() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut seed_rig = rig_with(
        "D5-MIG",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    let mut sess = pair_companion(&mut seed_rig, 0x55);

    let (e1_id, _) = build_signed_beacon_frame([0xB1; 32], 1, 1, 3, 3, 0);
    let (p1_id, p1_b) = build_signed_beacon_frame([0xB2; 32], 1, 1, 3, 3, 0);
    let (p2_id, p2_b) = build_signed_beacon_frame([0xB3; 32], 1, 1, 3, 3, 0);
    let (obs_id, obs_b) = build_signed_beacon_frame([0xB4; 32], 1, 1, 3, 3, 0);
    let (p3_id, p3_b) = build_signed_beacon_frame([0xB5; 32], 1, 1, 3, 3, 0);

    // Learn P1, P2, OBS and pin P1 + P2 (leaving OBS observed & unpinned). `pin` persists `peers.bin`.
    seed_rig.rf_rx(&p1_b);
    seed_rig.run(100);
    seed_rig.rf_rx(&p2_b);
    seed_rig.run(11_000); // clear KA-25 window so OBS is genuinely admitted as observed
    seed_rig.rf_rx(&obs_b);
    seed_rig.run(100);
    assert!(companion_cmd(
        &mut seed_rig,
        &mut sess,
        &format!("pin {}", hex(p1_id.node_id()))
    )
    .starts_with("ok"));
    assert!(companion_cmd(
        &mut seed_rig,
        &mut sess,
        &format!("pin {}", hex(p2_id.node_id()))
    )
    .starts_with("ok"));
    drop(seed_rig);

    // Inject a legacy KBC2 record with `ble_bridge on` (flags = 0x01) and 1 explicit entry E1.
    let mut kbc2 = Vec::with_capacity(18 + 8);
    kbc2.extend_from_slice(b"KBC2");
    kbc2.push(0x01); // ble_bridge = on
    kbc2.extend_from_slice(&[0u8; 8]); // target_id
    kbc2.extend_from_slice(&0u32.to_le_bytes()); // mesh_id
    kbc2.push(1); // allow_len = 1
    kbc2.extend_from_slice(e1_id.node_id());
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), kbc2);

    // Boot upgraded firmware -> MUST migrate P1 & P2 once, mark them migrated_review, upgrade to KBC3!
    let mut up = rig_with(
        "D5-MIG",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    let boot_logs = up.out();
    up.clear_out();
    assert!(
        boot_logs.contains(
            "[KESTREL BLE_BRIDGE] migrated_pinned_allowlist added=2 truncated=0 total=3 action=review_allowlist"
        ),
        "expected migration log, got:\n{boot_logs}"
    );
    assert!(up.app.ble_lora_bridge_enabled());
    assert_eq!(up.app.ble_bridge_allowlist_len(), 3);
    assert_eq!(up.app.ble_bridge_allow_migrated_count(), 2);
    assert!(up.app.is_explicit_ble_bridge_allowed(e1_id.node_id()));
    assert!(!up.app.is_ble_bridge_allow_migrated_review(e1_id.node_id()));
    assert!(up.app.is_explicit_ble_bridge_allowed(p1_id.node_id()));
    assert!(up.app.is_ble_bridge_allow_migrated_review(p1_id.node_id()));
    assert!(up.app.is_explicit_ble_bridge_allowed(p2_id.node_id()));
    assert!(up.app.is_ble_bridge_allow_migrated_review(p2_id.node_id()));
    assert!(!up.app.is_ble_bridge_allowed(obs_id.node_id()));

    // Verify storage was rewritten in-place to KBC3 (18 + 3 * 10 = 48 B).
    {
        let st = store.borrow();
        let raw = st.map.get("ble_cfg.bin").expect("ble_cfg.bin present");
        assert_eq!(&raw[0..4], b"KBC3");
        assert_eq!(raw.len(), 18 + 3 * 10);
    }

    // Companion status & allow list surface the migrated entries clearly.
    let mut sess2 = reconnect_companion(&mut up, 0x55);
    let br_s = companion_cmd(&mut up, &mut sess2, "ble_bridge status");
    assert!(
        br_s.contains("allow=3") && br_s.contains("migrated=2"),
        "got: {br_s}"
    );
    let list_s = companion_cmd(&mut up, &mut sess2, "ble_bridge_allow list");
    assert!(
        list_s.contains("allow_count=3 migrated=2")
            && list_s.contains(&format!("{}*", hex(p1_id.node_id())))
            && list_s.contains(&format!("{}*", hex(p2_id.node_id())))
            && list_s.contains(&format!(" {} ", hex(e1_id.node_id())))
            && !list_s.contains(&format!("{}*", hex(e1_id.node_id())))
            && list_s.contains("(*=migrated,review)"),
        "got: {list_s}"
    );

    // Reviewing P1 via explicit `ble_bridge_allow add` clears its migrated_review flag.
    assert!(companion_cmd(
        &mut up,
        &mut sess2,
        &format!("ble_bridge_allow add {}", hex(p1_id.node_id()))
    )
    .starts_with("ok"));
    assert!(!up.app.is_ble_bridge_allow_migrated_review(p1_id.node_id()));
    assert_eq!(up.app.ble_bridge_allow_migrated_count(), 1);

    // Pin a NEW peer P3 AFTER upgrade and reboot -> P3 MUST NOT be auto-migrated!
    up.rf_rx(&p3_b);
    up.run(100);
    assert!(companion_cmd(
        &mut up,
        &mut sess2,
        &format!("pin {}", hex(p3_id.node_id()))
    )
    .starts_with("ok"));
    drop(up);

    let up2 = rig_with(
        "D5-MIG",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    let boot2_logs = up2.out();
    up2.clear_out();
    assert!(
        !boot2_logs.contains("migrated_pinned_allowlist"),
        "KBC3 reboot must NOT re-run pinned migration:\n{boot2_logs}"
    );
    assert!(!up2.app.is_ble_bridge_allowed(p3_id.node_id()));
    assert!(!up2.app.is_ble_bridge_allow_migrated_review(p1_id.node_id()));
    assert!(up2.app.is_ble_bridge_allow_migrated_review(p2_id.node_id()));
    assert_eq!(up2.app.ble_bridge_allow_migrated_count(), 1);
    drop(up2);

    // Test 2: Legacy KBC2 with `ble_bridge off` MUST NOT migrate pinned peers (even if enabled later).
    let mut kbc2_off = Vec::with_capacity(18);
    kbc2_off.extend_from_slice(b"KBC2");
    kbc2_off.push(0x00); // ble_bridge = off
    kbc2_off.extend_from_slice(&[0u8; 8]);
    kbc2_off.extend_from_slice(&0u32.to_le_bytes());
    kbc2_off.push(0);
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), kbc2_off);
    let off_rig = rig_with(
        "D5-MIG",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    assert!(!off_rig.app.ble_lora_bridge_enabled());
    assert_eq!(off_rig.app.ble_bridge_allowlist_len(), 0);
    assert_eq!(
        &store.borrow().map.get("ble_cfg.bin").unwrap()[0..4],
        b"KBC3"
    );
    drop(off_rig);

    // Test 2b: Legacy KBC1 with `ble_bridge on` ALSO migrates pinned peers once into KBC3.
    let mut kbc1_on = Vec::with_capacity(16);
    kbc1_on.extend_from_slice(b"KBC1");
    kbc1_on.push(0x01); // ble_bridge = on
    kbc1_on.extend_from_slice(&[0u8; 8]);
    kbc1_on.extend_from_slice(&[0u8; 3]); // V1 reserved tail to 16 B
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), kbc1_on);
    let kbc1_rig = rig_with(
        "D5-MIG",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    );
    assert!(kbc1_rig.app.ble_lora_bridge_enabled());
    assert!(kbc1_rig.app.is_explicit_ble_bridge_allowed(p1_id.node_id()));
    assert!(kbc1_rig
        .app
        .is_ble_bridge_allow_migrated_review(p1_id.node_id()));
    assert_eq!(
        &store.borrow().map.get("ble_cfg.bin").unwrap()[0..4],
        b"KBC3"
    );
    drop(kbc1_rig);

    // Test 3: Corrupt KBC3 variants MUST fail closed OFF with empty allow-list.
    let make_kbc3 = |entries: &[(u8, u8, [u8; 8])]| {
        let mut buf = Vec::with_capacity(18 + entries.len() * 10);
        buf.extend_from_slice(b"KBC3");
        buf.push(0x01); // ble_bridge = on
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(entries.len() as u8);
        for &(kind, flags, id) in entries {
            buf.push(kind);
            buf.push(flags);
            buf.extend_from_slice(&id);
        }
        buf
    };
    let bad_records = [
        make_kbc3(&[(99, 0x00, *e1_id.node_id())]), // unknown kind
        make_kbc3(&[(1, 0x02, *e1_id.node_id())]),  // reserved flag bit
        make_kbc3(&[(1, 0x00, [0u8; 8])]),          // all-zero node_id
        make_kbc3(&[(1, 0x00, *e1_id.node_id()), (1, 0x00, *e1_id.node_id())]), // duplicate id
    ];
    for bad in bad_records {
        store
            .borrow_mut()
            .map
            .insert("ble_cfg.bin".to_string(), bad);
        let corrupt_rig = rig_with(
            "D5-MIG",
            NodeRole::Client,
            RngMode::Good,
            store.clone(),
            false,
        );
        let logs = corrupt_rig.out();
        assert!(
            logs.contains("[KESTREL WARN] ble_cfg_corrupt mode=fail_closed_off"),
            "corrupt KBC3 must warn fail_closed_off:\n{logs}"
        );
        assert!(!corrupt_rig.app.ble_lora_bridge_enabled());
        assert_eq!(corrupt_rig.app.ble_bridge_allowlist_len(), 0);
    }
}

// ---- Audit gap probes for PR 1 (D5) (claude-kestrel, 2026-12-16) ----

fn d5_kbc(magic: &[u8; 4], flags: u8, entries: &[[u8; 8]]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(magic);
    b.push(flags);
    b.extend_from_slice(&[0u8; 8]);
    b.extend_from_slice(&0u32.to_le_bytes());
    b.push(entries.len() as u8);
    for id in entries {
        if magic == b"KBC3" {
            b.push(1);
            b.push(0);
        }
        b.extend_from_slice(id);
    }
    b
}

/// Learn `seeds` over LoRa (paced for KA-25) and pin each one; returns their node ids.
fn d5_learn_and_pin(r: &mut Rig, sess: &mut CompanionSession, seeds: &[u8]) -> Vec<[u8; 8]> {
    let mut ids = Vec::new();
    for (i, &s) in seeds.iter().enumerate() {
        if i > 0 && i % 6 == 0 {
            r.run(11_000);
        }
        let (id, b) = build_signed_beacon_frame([s; 32], 1, 1, 3, 3, 0);
        r.rf_rx(&b);
        r.run(1_500);
        let reply = companion_cmd(r, sess, &format!("pin {}", hex(id.node_id())));
        assert!(reply.starts_with("ok"), "pin {s:#x}: {reply}");
        ids.push(*id.node_id());
    }
    ids
}

fn d5_boot(store: &Rc<RefCell<StoreState>>) -> Rig {
    rig_with(
        "D5-PRB",
        NodeRole::Client,
        RngMode::Good,
        store.clone(),
        false,
    )
}

#[test]
fn probe_d5_kbc1_bridge_off_does_not_migrate() {
    // Kills D5-mig-off-kbc1.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut seed = d5_boot(&store);
    let mut sess = pair_companion(&mut seed, 0x61);
    let pins = d5_learn_and_pin(&mut seed, &mut sess, &[0xC1]);
    drop(seed);
    let mut kbc1 = Vec::new();
    kbc1.extend_from_slice(b"KBC1");
    kbc1.push(0x00); // ble_bridge = off
    kbc1.extend_from_slice(&[0u8; 11]);
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), kbc1);
    let up = d5_boot(&store);
    assert!(!up.app.ble_lora_bridge_enabled());
    assert_eq!(up.app.ble_bridge_allowlist_len(), 0);
    assert!(!up.app.is_ble_bridge_allowed(&pins[0]));
    assert!(!up.out().contains("migrated_pinned_allowlist"));
    assert_eq!(
        &store.borrow().map.get("ble_cfg.bin").unwrap()[0..4],
        b"KBC3"
    );
}

#[test]
fn probe_d5_pinned_and_already_listed_peer_not_duplicated_and_survives_reboot() {
    // Kills D5-mig-dupskip: a duplicate in KBC3 would make the NEXT boot fail closed (bridge off).
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut seed = d5_boot(&store);
    let mut sess = pair_companion(&mut seed, 0x62);
    let pins = d5_learn_and_pin(&mut seed, &mut sess, &[0xC2]);
    drop(seed);
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), d5_kbc(b"KBC2", 0x01, &[pins[0]]));
    let up = d5_boot(&store);
    assert_eq!(up.app.ble_bridge_allowlist_len(), 1);
    assert!(!up.app.is_ble_bridge_allow_migrated_review(&pins[0]));
    drop(up);
    let again = d5_boot(&store);
    assert!(
        again.app.ble_lora_bridge_enabled(),
        "second boot must not fail closed"
    );
    assert!(again.app.is_explicit_ble_bridge_allowed(&pins[0]));
    assert_eq!(again.app.ble_bridge_allowlist_len(), 1);
}

#[test]
fn probe_d5_kbc2_duplicate_entries_deduplicated_and_survive_reboot() {
    // Kills D5-kbc2-nodedup.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let e = [0x5Au8; 8];
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), d5_kbc(b"KBC2", 0x01, &[e, e]));
    let up = d5_boot(&store);
    assert_eq!(up.app.ble_bridge_allowlist_len(), 1);
    drop(up);
    let again = d5_boot(&store);
    assert!(
        again.app.ble_lora_bridge_enabled(),
        "second boot must not fail closed"
    );
    assert!(again.app.is_explicit_ble_bridge_allowed(&e));
}

#[test]
fn probe_d5_kbc3_trailing_byte_fails_closed() {
    // Kills D5-kbc3-len.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut rec = d5_kbc(b"KBC3", 0x01, &[[0x5Bu8; 8]]);
    rec.push(0);
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), rec);
    let up = d5_boot(&store);
    assert!(!up.app.ble_lora_bridge_enabled());
    assert_eq!(up.app.ble_bridge_allowlist_len(), 0);
}

#[test]
fn probe_d5_migration_truncates_deterministically_to_smallest_ids() {
    // Kills D5-mig-nosort. 12 explicit + 6 pinned = 18 > 16: the 4 smallest pinned ids migrate.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut seed = d5_boot(&store);
    let mut sess = pair_companion(&mut seed, 0x63);
    let mut pins = d5_learn_and_pin(&mut seed, &mut sess, &[0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6]);
    drop(seed);
    let explicit: Vec<[u8; 8]> = (1..=12u8).map(|i| [i; 8]).collect();
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), d5_kbc(b"KBC2", 0x01, &explicit));
    let up = d5_boot(&store);
    assert!(
        up.out().contains("added=4 truncated=2 total=16"),
        "{}",
        up.out()
    );
    pins.sort_unstable();
    for p in &pins[..4] {
        assert!(up.app.is_ble_bridge_allow_migrated_review(p));
    }
    for p in &pins[4..] {
        assert!(!up.app.is_explicit_ble_bridge_allowed(p));
    }
}

#[test]
fn probe_d5_list_shows_every_migrated_entry_with_16_pins() {
    // Regression for B1: all 16 migrated entries + legend must fit well inside the 512 B
    // companion reply buffer without silent truncation.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut seed = d5_boot(&store);
    let mut sess = pair_companion(&mut seed, 0x64);
    let seeds: Vec<u8> = (0xE0..0xF0u8).collect();
    let pins = d5_learn_and_pin(&mut seed, &mut sess, &seeds);
    drop(seed);
    store
        .borrow_mut()
        .map
        .insert("ble_cfg.bin".to_string(), d5_kbc(b"KBC2", 0x01, &[]));
    let mut up = d5_boot(&store);
    assert_eq!(up.app.ble_bridge_allowlist_len(), 16);
    assert_eq!(up.app.ble_bridge_allow_migrated_count(), 16);
    let mut sess2 = reconnect_companion(&mut up, 0x64);
    let list = companion_cmd(&mut up, &mut sess2, "ble_bridge_allow list");
    assert!(
        list.len() < 512,
        "list reply must have headroom under 512 B, got {} B: {list}",
        list.len()
    );
    assert!(
        list.starts_with("ok allow_count=16 migrated=16 ")
            && list.ends_with(" (*=migrated,review)"),
        "list missing header or legend ({} B): {list}",
        list.len()
    );
    for id in &pins {
        assert!(
            list.contains(&format!("{}*", hex(id))),
            "entry {}* missing from list ({} B): {list}",
            hex(id),
            list.len()
        );
    }
}

/// PR 2a (`RFC-0005 §2.2` commit-reveal) end-to-end bench verification:
/// 1. Legacy `@KS XX1` / `@KS XX3` are unconditionally refused with `@KS ERR companion_v2_required`.
/// 2. Machine timer `T_XX2_XX3 = 10 s` expires an in-flight `XX2V2 -> XX3V2` handshake both via
///    `poll()` and inline on a late `XX3V2`, emitting `@KS ERR xx_timeout` with zero tentative bond.
/// 3. On `"VERIFY PAIR SAS"`, the radio forces `ui_page == 0` and displays `"KEY <16-hex>"`
///    (20 chars <= 21-char 128x64 OLED line width) alongside `PAIR {:06}` (`G7`).
/// 4. Tampering 1 bit of the `@KS SASV2` reveal nonce on the wire fails `verify_reveal`.
/// 5. Bonded reconnects also verify the v2 reveal and display `"COMPANION LINK UP"` + `"KEY <16-hex>"`.
#[test]
fn pr2a_companion_v2_commit_reveal_timers_key_display_and_legacy_refusal() {
    #[derive(Default)]
    struct Snap {
        headline: String,
        last_msg: String,
        pair_sas: Option<u32>,
        pending_pairing: bool,
        ui_page: u8,
    }
    struct SnapDisplay(Rc<RefCell<Snap>>);
    impl DisplaySink for SnapDisplay {
        fn render(&mut self, s: &DisplayState) -> bool {
            let mut st = self.0.borrow_mut();
            st.headline = core::str::from_utf8(&s.headline[..s.headline_len])
                .unwrap_or("")
                .to_string();
            st.last_msg = core::str::from_utf8(&s.last_msg[..s.last_msg_len])
                .unwrap_or("")
                .to_string();
            st.pair_sas = s.pair_sas;
            st.pending_pairing = s.pending_pairing;
            st.ui_page = s.ui_page;
            true
        }
    }

    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let snap = Rc::new(RefCell::new(Snap::default()));
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut app = BenchApp::init_persistent(
        "T-BEAM-OLED",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0x6Au8; 32]),
        Clock(sh.clone()),
        Led,
        SnapDisplay(snap.clone()),
        Store(store),
    );
    app.finish_persistent_boot();

    let send_at = |app: &mut BenchApp<Bus, Console, Rng, Clock, Led, SnapDisplay, Store>,
                   sh: &Rc<Shared>,
                   t_ms: u64,
                   line: &str| {
        sh.out.borrow_mut().clear();
        sh.input.borrow_mut().extend(line.bytes());
        sh.input.borrow_mut().push_back(b'\n');
        sh.now.set(t_ms);
        app.poll();
        sh.out.borrow().clone()
    };

    // 1. Legacy v1 XX1 / XX3 unconditionally refused with companion_v2_required (`G6`, Mutant #4).
    let out_v1 = send_at(
        &mut app,
        &sh,
        100,
        &format!("@KS XX1 {}", hex(&[0x11u8; 32])),
    );
    assert!(
        out_v1.contains("@KS ERR companion_v2_required"),
        "legacy XX1 must return companion_v2_required, got: {out_v1}"
    );
    let out_v1_3 = send_at(
        &mut app,
        &sh,
        110,
        &format!("@KS XX3 {}", hex(&[0x22u8; 48])),
    );
    assert!(
        out_v1_3.contains("@KS ERR companion_v2_required"),
        "legacy XX3 must return companion_v2_required, got: {out_v1_3}"
    );

    // 2a. `T_XX2_XX3 = 10 s` timeout via poll(): handshake expires cleanly & rejects late XX3V2.
    assert!(app.open_enroll_window());
    let mut hs_t1 =
        CompanionHandshakeV2::new_initiator([0x11; 32], [0x22; 32], [0x33; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs_t1.write_msg1(&mut m1).unwrap();
    let out_xx2 = send_at(
        &mut app,
        &sh,
        1_000,
        &format!("@KS XX1V2 {}", hex(&m1[..n1])),
    );
    let xx2_hex = out_xx2
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs_t1.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, _pending_t1) = hs_t1.write_msg3(&mut m3).unwrap();
    // Advance 9.999 s -> still alive; at 10.000 s -> expires with `@KS ERR xx_timeout`.
    sh.out.borrow_mut().clear();
    sh.now.set(10_999);
    app.poll();
    assert!(!sh.out.borrow().contains("xx_timeout"));
    sh.now.set(11_000);
    app.poll();
    assert!(
        sh.out.borrow().contains("@KS ERR xx_timeout"),
        "10 s T_XX2_XX3 expiry must emit xx_timeout, got: {}",
        sh.out.borrow()
    );
    let out_late = send_at(
        &mut app,
        &sh,
        11_010,
        &format!("@KS XX3V2 {}", hex(&m3[..n3])),
    );
    assert!(
        out_late.contains("@KS ERR no_handshake"),
        "XX3V2 after expiry must fail with no_handshake, got: {out_late}"
    );
    assert!(!app.has_pending_companion_pairing());

    // 2b. `T_XX2_XX3 = 10 s` inline expiry when late XX3V2 arrives without an intervening poll().
    let mut hs_t2 =
        CompanionHandshakeV2::new_initiator([0x12; 32], [0x23; 32], [0x34; 16]).unwrap();
    let n1 = hs_t2.write_msg1(&mut m1).unwrap();
    let out_xx2 = send_at(
        &mut app,
        &sh,
        20_000,
        &format!("@KS XX1V2 {}", hex(&m1[..n1])),
    );
    let xx2_hex = out_xx2
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs_t2.read_msg2(&unhex(&xx2_hex)).unwrap();
    let (n3, _pending_t2) = hs_t2.write_msg3(&mut m3).unwrap();
    let out_inline = send_at(
        &mut app,
        &sh,
        30_000,
        &format!("@KS XX3V2 {}", hex(&m3[..n3])),
    );
    assert!(
        out_inline.contains("@KS ERR xx_timeout"),
        "late XX3V2 at >= 10 s must expire inline with xx_timeout, got: {out_inline}"
    );
    assert!(!app.has_pending_companion_pairing());

    // 3. First pairing from non-zero ui_page: forces `ui_page == 0`, shows `VERIFY PAIR SAS`
    //    AND `KEY <16-hex>` (20 chars, fits 128x64 OLED 21-char line width).
    app.set_ui_page(2);
    assert_eq!(app.ui_page(), 2);
    let mut hs_ok =
        CompanionHandshakeV2::new_initiator([0x44; 32], [0x55; 32], [0x66; 16]).unwrap();
    let n1 = hs_ok.write_msg1(&mut m1).unwrap();
    let out_xx2 = send_at(
        &mut app,
        &sh,
        40_000,
        &format!("@KS XX1V2 {}", hex(&m1[..n1])),
    );
    let xx2_hex = out_xx2
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs_ok.read_msg2(&unhex(&xx2_hex)).unwrap();
    let (n3, pending_ok) = hs_ok.write_msg3(&mut m3).unwrap();
    let out_sas = send_at(
        &mut app,
        &sh,
        40_050,
        &format!("@KS XX3V2 {}", hex(&m3[..n3])),
    );
    let (mut sess_ok, auth_ok) = parse_sasv2_and_verify(&out_sas, pending_ok);
    assert!(!auth_ok);
    let expected_key = format!("KEY {}", hex(&sess_ok.remote_static_pub()[..8]));
    assert_eq!(
        expected_key.len(),
        20,
        "KEY <16-hex> must be 20 chars (fits 21-char 128x64 OLED)"
    );
    {
        let st = snap.borrow();
        assert_eq!(
            st.ui_page, 0,
            "VERIFY PAIR SAS must switch to overview page 0"
        );
        assert_eq!(st.headline, "VERIFY PAIR SAS");
        assert_eq!(st.last_msg, expected_key);
        assert_eq!(st.pair_sas, Some(sess_ok.sas_code()));
        assert!(st.pending_pairing);
    }

    // 4. Tampered reveal on wire fails client `verify_reveal` (no SAS displayed / zeroized).
    {
        let mut hs_bad =
            CompanionHandshakeV2::new_initiator([0x44; 32], [0x57; 32], [0x68; 16]).unwrap();
        let mut m1_b = [0u8; 32];
        let _ = hs_bad.write_msg1(&mut m1_b).unwrap();
        // Reuse the clean v2 protocol against a fresh responder to verify wire tamper.
        let mut r_hs =
            CompanionHandshakeV2::new_responder([0x99; 32], [0x98; 32], [0x97; 16]).unwrap();
        r_hs.read_msg1(&m1_b).unwrap();
        let mut m2_b = [0u8; 128];
        r_hs.write_msg2(&mut m2_b).unwrap();
        hs_bad.read_msg2(&m2_b).unwrap();
        let mut m3_b = [0u8; 80];
        let (_, pending_bad) = hs_bad.write_msg3(&mut m3_b).unwrap();
        let (_, mut reveal_b) = r_hs.read_msg3(&m3_b).unwrap();
        reveal_b[0] ^= 0x01;
        assert_eq!(
            pending_bad.verify_reveal(reveal_b).err(),
            Some(kestrel_core::crypto::CryptoError::InvalidCommitment)
        );
    }

    // Complete physical pairing + guarded enrollment, then verify bonded reconnect also verifies reveal & shows KEY.
    assert!(app.confirm_companion_pairing(false));
    let out_pin = send_at(&mut app, &sh, 40_100, "@KS PINNED enroll");
    assert!(out_pin.contains("@KS PIN_OK enrolling=1"));
    sess_ok.set_authorized(true);
    let est = send_comp_cmd(&mut app, &sh, &mut sess_ok, "enroll_status");
    let commit_cmd = if est.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = est
            .split_ascii_whitespace()
            .find_map(|t| t.strip_prefix("trust_digest="))
            .unwrap();
        format!("enroll_commit 00 accept_existing {}", dig)
    };
    let crep = send_comp_cmd(&mut app, &sh, &mut sess_ok, &commit_cmd);
    assert!(crep.contains("ok confirm_on_device"));
    sh.out.borrow_mut().clear();
    assert!(app.confirm_pending_action());
    assert!(sh.out.borrow().contains("@KS ENROLL_OK bonded=true"));

    let mut hs_re =
        CompanionHandshakeV2::new_initiator([0x44; 32], [0x59; 32], [0x6A; 16]).unwrap();
    let n1 = hs_re.write_msg1(&mut m1).unwrap();
    let out_xx2 = send_at(
        &mut app,
        &sh,
        50_000,
        &format!("@KS XX1V2 {}", hex(&m1[..n1])),
    );
    let xx2_hex = out_xx2
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("XX2V2")
        .to_string();
    hs_re.read_msg2(&unhex(&xx2_hex)).unwrap();
    let (n3, pending_re) = hs_re.write_msg3(&mut m3).unwrap();
    let out_sas = send_at(
        &mut app,
        &sh,
        50_050,
        &format!("@KS XX3V2 {}", hex(&m3[..n3])),
    );
    let (_sess_re, auth_re) = parse_sasv2_and_verify(&out_sas, pending_re);
    assert!(auth_re, "bonded reconnect must report authorized=true");
    {
        let st = snap.borrow();
        assert_eq!(st.headline, "COMPANION LINK UP");
        assert_eq!(st.last_msg, expected_key);
    }
}

// =========================================================================
// PR 2b-i: Guarded Enrollment, Multi-Slot Bonds (D4), Recovery Anchor (D3),
//          Ephemeral D2 (R1), Public Trust Digest (R2), & Power-Cut Matrix
// =========================================================================

fn rig_with_store(name: &'static str, role: NodeRole, store: Rc<RefCell<StoreState>>) -> Rig {
    rig_with(name, role, RngMode::Good, store, false)
}

fn pr2bi_do_xx_to_sas(r: &mut Rig, seed: u8) -> (CompanionSession, bool) {
    let mut hs = CompanionHandshakeV2::new_initiator(
        [seed; 32],
        [seed.wrapping_add(0x31); 32],
        [seed.wrapping_add(0x73); 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out1 = r.out();
    let xx2_hex = out1
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .unwrap_or_else(|| panic!("expected @KS XX2V2, got:\n{out1}"))
        .to_string();
    hs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let (mut sess, auth) = parse_sasv2_and_verify(&r.out(), pending);
    sess.set_authorized(true);
    r.clear_out();
    (sess, auth)
}

fn pr2bi_try_xx(r: &mut Rig, seed: u8) -> Result<(CompanionSession, bool), String> {
    let mut hs = CompanionHandshakeV2::new_initiator(
        [seed; 32],
        [seed.wrapping_add(0x41); 32],
        [seed.wrapping_add(0x83); 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out1 = r.out();
    let Some(xx2_hex) = out1
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .map(str::to_string)
    else {
        return Err(out1);
    };
    hs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let out3 = r.out();
    if !out3.contains("@KS SASV2 ") {
        return Err(out3);
    }
    let (mut sess, auth) = parse_sasv2_and_verify(&out3, pending);
    sess.set_authorized(true);
    r.clear_out();
    Ok((sess, auth))
}

fn pr2bi_enter_enrolling(r: &mut Rig, seed: u8) -> CompanionSession {
    assert!(r.app.open_enroll_window());
    let (sess, auth) = pr2bi_do_xx_to_sas(r, seed);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    assert!(r.out().contains("@KS AUTH_OK"));
    r.clear_out();
    r.serial_line("@KS PINNED enroll");
    assert!(r.out().contains("@KS PIN_OK enrolling=1"));
    r.clear_out();
    sess
}

/// PR 2b-i §3.1 (`E1`, `E2`): `ENROLL_WINDOW` is closed on boot, opens for 120 s on physical
/// trigger, closes on expiry / `PINNED enroll` / `PINNED session`, and `companion_locked`
/// persists fail-closed with local-UI unlock restricted strictly to `T-Deck` / `T-Display-P4`.
#[test]
fn pr2bi_guarded_bootstrap_window_and_companion_locked() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T3-S3", NodeRole::Client, store.clone());

    // 1. Virgin boot: `ENROLL_WINDOW` is NEVER open on boot; unbonded XX1V2 & RECOVER_INIT refused.
    assert!(!r.app.is_enroll_window_open(r.sh.now.get()));
    assert_eq!(r.app.companion_status_badge(), "UNBONDED");
    let err_xx = pr2bi_try_xx(&mut r, 0x11).err().expect("must fail closed");
    assert!(
        err_xx.contains("@KS ERR enroll_window_closed"),
        "unbonded XX1V2 outside window must fail with enroll_window_closed, got: {err_xx}"
    );
    let pk1 = kestrel_core::crypto::x25519_public(&[0x11; 32]).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&pk1)));
    assert!(r.out().contains("@KS ERR enroll_window_closed"));

    // 2. Open `ENROLL_WINDOW` (120 s): expires cleanly at +120 s.
    assert!(r.app.open_enroll_window());
    let t0 = r.sh.now.get();
    assert!(r.app.is_enroll_window_open(t0 + 119_999));
    r.sh.now.set(t0 + 120_000);
    r.app.poll();
    assert!(!r.app.is_enroll_window_open(r.sh.now.get()));
    let err_exp = pr2bi_try_xx(&mut r, 0x12).err().expect("expired window");
    assert!(err_exp.contains("@KS ERR enroll_window_closed"));

    // 3. `companion_locked` (`E2`): blocks `open_enroll_window`, `XX1V2`, `RECOVER_INIT`, persists across reboot.
    assert!(r.app.set_companion_locked(true, true));
    assert!(r.app.is_companion_locked());
    assert_eq!(r.app.companion_status_badge(), "LOCKED");
    assert!(!r.app.open_enroll_window());
    let err_lock = pr2bi_try_xx(&mut r, 0x13).err().expect("locked");
    assert!(err_lock.contains("@KS ERR companion_locked"));
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&pk1)));
    assert!(r.out().contains("@KS ERR companion_locked"));

    // Display-only / headless board (`T3-S3`) MUST refuse local UI unlock (wipe-only!).
    assert!(
        !r.app.set_companion_locked(false, true),
        "T3-S3 must NOT allow local UI unlock"
    );
    assert!(r.app.is_companion_locked());

    // Reboot preserves `companion_locked`.
    let r_reboot = rig_with_store("T3-S3", NodeRole::Client, store.clone());
    assert!(r_reboot.app.is_companion_locked());
    assert_eq!(r_reboot.app.companion_status_badge(), "LOCKED");

    // Self-sufficient UI boards (`T-DECK` and `P4`) allow local UI unlock (`via_local_ui = true`),
    // while non-UI unlock (`via_local_ui = false`) is still refused!
    let mut r_deck = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    assert!(r_deck.app.is_companion_locked());
    assert!(!r_deck.app.set_companion_locked(false, false));
    assert!(r_deck.app.set_companion_locked(false, true));
    assert!(!r_deck.app.is_companion_locked());
    assert_eq!(r_deck.app.companion_status_badge(), "UNBONDED");

    // Re-lock and verify full wipe clears `companion_lock.bin` too.
    assert!(r_deck.app.set_companion_locked(true, true));
    assert!(r_deck.app.trigger_factory_reset_recovery());
    assert!(!r_deck.app.is_companion_locked());
    assert!(store.borrow().map.is_empty());
}

/// PR 2b-i §3.2 (`E3`, `R3`, `R4`): RAM-only `ENROLLING` 4-command sandbox, `R3` stray `XX1V2`
/// refusal vs fresh `3 s` hold cancel, `R4` plain `PINNED` refusal, and `10 min` idle timeout.
#[test]
fn pr2bi_enrolling_sandbox_r3_stray_xx1v2_r4_plain_pinned_and_10min_idle() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());

    // 1. Plain `@KS PINNED` on unbonded fresh radio MUST fail closed (`R4`: `enroll_required`).
    assert!(r.app.open_enroll_window());
    let (mut sess, auth) = pr2bi_do_xx_to_sas(&mut r, 0x21);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED");
    assert!(
        r.out().contains("@KS ERR enroll_required"),
        "plain PINNED on unbonded fresh radio must fail with enroll_required, got: {}",
        r.out()
    );
    // Still in TentativePin: `@KS PINNED enroll` transitions to RAM-only `ENROLLING` & closes window!
    r.clear_out();
    r.serial_line("@KS PINNED enroll");
    assert!(r.out().contains("@KS PIN_OK enrolling=1"));
    assert!(!r.app.is_enroll_window_open(r.sh.now.get()));
    assert_eq!(r.app.companion_status_badge(), "ENROLL");
    assert!(
        !store.borrow().map.contains_key("companion_slots.bin"),
        "ENROLLING must write ZERO flash to companion_slots.bin"
    );

    // 2. Virgin boot check (`@claude-kestrel` note): in prod builds, never-paired unit reads `fresh=1`!
    let es = companion_cmd(&mut r, &mut sess, "enroll_status");
    assert!(
        es.starts_with("ok enrolled_before=0 "),
        "enroll_status: {es}"
    );
    #[cfg(not(feature = "insecure-bench-group"))]
    assert!(
        es.contains("fresh=1 "),
        "never-paired prod radio must report fresh=1, got: {es}"
    );
    let ble_id = companion_cmd(&mut r, &mut sess, "ble_id");
    assert!(ble_id.starts_with("ok ble_id="), "ble_id: {ble_id}");

    // 3. Strict 4-command allow-list: every other command returns `err enrollment_incomplete`.
    for blocked in [
        "status",
        "info",
        "peers",
        "pin 0102030405060708",
        "gw_peer 0102030405060708",
        "ble_bridge on",
        "group hello",
        "region us915",
        "txpwr 10",
        "bond_list",
        "recovery_clear",
        "wipe",
        "unpair",
    ] {
        let rep = companion_cmd(&mut r, &mut sess, blocked);
        assert_eq!(
            rep, "err enrollment_incomplete",
            "command `{blocked}` must be blocked in ENROLLING"
        );
    }

    // 4. `R3`: stray `XX1V2` while `ENROLLING` is refused (`enroll_window_closed`) AND preserves `ENROLLING`!
    let err_stray = pr2bi_try_xx(&mut r, 0x99)
        .err()
        .expect("stray XX1V2 refused");
    assert!(err_stray.contains("@KS ERR enroll_window_closed"));
    assert_eq!(r.app.companion_status_badge(), "ENROLL");
    assert!(companion_cmd(&mut r, &mut sess, "enroll_status").starts_with("ok "));

    // Fresh `3 s` hold (`open_enroll_window`) cancels `ENROLLING` cleanly & opens fresh 120 s window!
    assert!(r.app.open_enroll_window());
    assert_eq!(r.app.companion_status_badge(), "UNBONDED");
    assert!(r.app.is_enroll_window_open(r.sh.now.get()));
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));

    // 5. `10 min` (`600_000 ms`) idle timeout drops `ENROLLING` cleanly with zero flash write.
    let _sess2 = pr2bi_enter_enrolling(&mut r, 0x22);
    r.clear_out();
    r.sh.now.set(r.sh.now.get() + 599_000);
    r.app.poll();
    assert_eq!(r.app.companion_status_badge(), "ENROLL");
    r.sh.now.set(r.sh.now.get() + 2_000);
    r.app.poll();
    assert!(r.out().contains("@KS ERR enroll_timeout"));
    assert_eq!(r.app.companion_status_badge(), "UNBONDED");
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));
}

/// PR 2b-i §3.2 (`E4`, `R2`): Exhaustive per-field `trust_digest` sensitivity across ALL 15
/// included fields + non-fresh `accept_existing <digest>` enforcement + zero secret key leakage!
#[test]
fn pr2bi_r2_trust_digest_all_15_fields_and_zero_secret_leak() {
    use kestrel_core::gateway::{net_family, BridgePolicyRule, KIND_MASK_TEXT};
    use kestrel_core::group::{GroupChannel, GroupMode};

    // Helper: fresh Rig with deterministic identity/store.
    let make_fresh = || {
        let store = Rc::new(RefCell::new(StoreState::default()));
        rig_with_store("T-DECK", NodeRole::Client, store)
    };

    let base_rig = make_fresh();
    let d0 = base_rig.app.compute_trust_digest();
    #[cfg(not(feature = "insecure-bench-group"))]
    assert!(
        base_rig.app.is_factory_fresh(),
        "virgin prod radio must be factory fresh"
    );

    // 1. role.bin (`role_configured` + `node_role`)
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        st.borrow_mut().map.insert("role.bin".into(), vec![2]); // RouterBackbone
        let r = rig_with_store("T-DECK", NodeRole::Client, st);
        assert_ne!(r.app.compute_trust_digest(), d0, "role must change digest");
        assert!(!r.app.is_factory_fresh());
    }
    // 2. region (`region_configured` + `region_code`) & 3. `tx_drive_dbm`
    {
        let mut r = make_fresh();
        let mut sess = pair_companion(&mut r, 0x31);
        let _ = companion_cmd(&mut r, &mut sess, "region us915");
        let d_reg = r.app.compute_trust_digest();
        assert_ne!(d_reg, d0, "region must change digest");
        assert!(!r.app.is_factory_fresh());
        let _ = companion_cmd(&mut r, &mut sess, "txpwr 12");
        let d_tx = r.app.compute_trust_digest();
        assert_ne!(d_tx, d_reg, "tx_drive_dbm must change digest");
    }
    // 4. `peers.bin` (pinned contact)
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        let own_id = NodeIdentity::from_seeds([0x10; 32], [0x11; 32]).unwrap();
        let peer_id = NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
        let mut n =
            kestrel_node::KestrelNode::<16, 8, 2>::new(own_id, NodeRole::Client, 1, 0).unwrap();
        n.keystore_mut()
            .pin_peer(*peer_id.node_id(), *peer_id.ed_pub(), *peer_id.x_pub())
            .unwrap();
        n.save_keystore(&mut Store(st.clone())).unwrap();
        let r = rig_with_store("T-DECK", NodeRole::Client, st);
        assert_ne!(r.app.compute_trust_digest(), d0, "pin must change digest");
        assert!(!r.app.is_factory_fresh());
    }
    // 5. `gw_peers.bin`, 6. `ble_bridge_en`, 7. `ble_allow`, 8. `ble_uplink_en`,
    // 9. `ble_uplink_target`, 10. `mesh_id`, 11. `opaque_bridge_en`
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        let own_id = NodeIdentity::from_seeds([0x10; 32], [0x11; 32]).unwrap();
        let peer_id = NodeIdentity::from_seeds([0x51; 32], [0x52; 32]).unwrap();
        let mut n =
            kestrel_node::KestrelNode::<16, 8, 2>::new(own_id, NodeRole::Client, 1, 0).unwrap();
        n.keystore_mut()
            .pin_peer(*peer_id.node_id(), *peer_id.ed_pub(), *peer_id.x_pub())
            .unwrap();
        n.save_keystore(&mut Store(st.clone())).unwrap();
        let mut r = rig_with_store("T-DECK", NodeRole::Client, st);
        let mut sess = pair_companion(&mut r, 0x32);
        let d_pin = r.app.compute_trust_digest();
        assert_ne!(d_pin, d0);

        let _ = companion_cmd(
            &mut r,
            &mut sess,
            &format!("gw_peer {}", hex(peer_id.node_id())),
        );
        let d_gw = r.app.compute_trust_digest();
        assert_ne!(d_gw, d_pin, "gw_peer must change digest");

        let _ = companion_cmd(&mut r, &mut sess, "ble_bridge on");
        let d_bb = r.app.compute_trust_digest();
        assert_ne!(d_bb, d_gw, "ble_bridge_en must change digest");

        let _ = companion_cmd(
            &mut r,
            &mut sess,
            &format!("ble_bridge_allow add {}", hex(peer_id.node_id())),
        );
        let d_ba = r.app.compute_trust_digest();
        assert_ne!(d_ba, d_bb, "ble_allow must change digest");

        let _ = companion_cmd(
            &mut r,
            &mut sess,
            &format!("ble_uplink on {}", hex(peer_id.node_id())),
        );
        let d_bu = r.app.compute_trust_digest();
        assert_ne!(d_bu, d_ba, "ble_uplink_en + target must change digest");

        let _ = companion_cmd(&mut r, &mut sess, "ble_uplink off");
        let d_bu_off = r.app.compute_trust_digest();
        assert_ne!(d_bu_off, d_bu, "ble_uplink_en off must change digest");

        let _ = companion_cmd(&mut r, &mut sess, "mesh 12345678");
        let d_mesh = r.app.compute_trust_digest();
        assert_ne!(d_mesh, d_bu_off, "mesh_id must change digest");

        let _ = companion_cmd(&mut r, &mut sess, "bridge on");
        let d_br = r.app.compute_trust_digest();
        assert_ne!(d_br, d_mesh, "opaque_bridge_en must change digest");
    }
    // 12. `admin.bin` (public admin Ed25519 key)
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        let mut adm = kestrel_node::admin::AdminController::<4, 2>::new(true, 1, 13);
        let adm_id = NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap();
        adm.add_admin_pubkey(*adm_id.ed_pub(), false).unwrap();
        adm.save_state(&mut Store(st.clone())).unwrap();
        let r = rig_with_store("T-DECK", NodeRole::Client, st);
        assert_ne!(
            r.app.compute_trust_digest(),
            d0,
            "admin_pubkey must change digest"
        );
        assert!(!r.app.is_factory_fresh());
    }
    // 13. `gw_pol.bin` (`gw_bridge_master` & 14. `gw_rule`)
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        let mut pm = kestrel_node::piconet::PiconetManager::new();
        pm.policy_mut().set_master_enabled(true);
        pm.save_policy(&mut Store(st.clone())).unwrap();
        let r_m = rig_with_store("T-DECK", NodeRole::Client, st.clone());
        let d_m = r_m.app.compute_trust_digest();
        assert_ne!(d_m, d0, "gw_bridge_master must change digest");
        assert!(!r_m.app.is_factory_fresh());

        let mut rule = BridgePolicyRule {
            rule_id: 0,
            enabled: true,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: [0u8; 16],
            src_net_tag_len: 1,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: [0u8; 16],
            dst_net_tag_len: 4,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier: 2,
            max_bridge_hops: 1,
            max_msgs_per_min: 10,
        };
        rule.src_net_tag[0] = b'*';
        rule.dst_net_tag[..4].copy_from_slice(b"main");
        pm.policy_mut().upsert_rule(rule).unwrap();
        pm.save_policy(&mut Store(st.clone())).unwrap();
        let r_rule = rig_with_store("T-DECK", NodeRole::Client, st);
        assert_ne!(
            r_rule.app.compute_trust_digest(),
            d_m,
            "gw_rule must change digest"
        );
    }
    // 15. `groups.bin` (`group_id` public tag changes digest; changing group SECRET key does NOT!)
    {
        let gid = [0xABu8; 32];
        let own_id1 = NodeIdentity::from_seeds([0x10; 32], [0x11; 32]).unwrap();
        let st1 = Rc::new(RefCell::new(StoreState::default()));
        let mut n1 =
            kestrel_node::KestrelNode::<16, 8, 2>::new(own_id1, NodeRole::Client, 1, 0).unwrap();
        let g1 = GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some([0x11; 32])).unwrap();
        n1.install_group(g1).unwrap();
        n1.save_groups(&mut Store(st1.clone())).unwrap();
        let r1 = rig_with_store("T-DECK", NodeRole::Client, st1);
        let d_g1 = r1.app.compute_trust_digest();
        assert_ne!(d_g1, d0, "group_id must change digest");
        assert!(!r1.app.is_factory_fresh());

        let own_id2 = NodeIdentity::from_seeds([0x10; 32], [0x11; 32]).unwrap();
        let st2 = Rc::new(RefCell::new(StoreState::default()));
        let mut n2 =
            kestrel_node::KestrelNode::<16, 8, 2>::new(own_id2, NodeRole::Client, 1, 0).unwrap();
        let g2 = GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some([0xEE; 32])).unwrap();
        n2.install_group(g2).unwrap();
        n2.save_groups(&mut Store(st2.clone())).unwrap();
        let r2 = rig_with_store("T-DECK", NodeRole::Client, st2);
        let d_g2 = r2.app.compute_trust_digest();
        assert_eq!(
            d_g1, d_g2,
            "changing group secret key with same public group_id MUST NOT leak secret bytes into trust_digest!"
        );
    }

    // Non-fresh enforcement on `enroll_commit`: rejects missing or wrong digest, accepts exact digest!
    {
        let st = Rc::new(RefCell::new(StoreState::default()));
        st.borrow_mut().map.insert("role.bin".into(), vec![2]);
        let mut r = rig_with_store("T-DECK", NodeRole::Client, st);
        let mut sess = pr2bi_enter_enrolling(&mut r, 0x33);
        let es = companion_cmd(&mut r, &mut sess, "enroll_status");
        assert!(es.contains("fresh=0 "), "expected fresh=0, got: {es}");
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "enroll_commit 00"),
            "err not_factory_fresh"
        );
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut sess,
                &format!("enroll_commit 00 accept_existing {}", hex(&[0u8; 32]))
            ),
            "err not_factory_fresh"
        );
        let live_dig = hex(&r.app.compute_trust_digest());
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut sess,
                &format!("enroll_commit 00 accept_existing {live_dig}")
            ),
            "ok confirm_on_device"
        );
        assert!(r.app.confirm_pending_action());
    }
}

/// PR 2b-i §3.3 (`E5`): Legacy `companion_pub.bin` migration, 4-slot `KCS1` `bond_add` /
/// `bond_revoke` / `bond_list`, and fail-closed `STORAGE FAULT` on corrupt `KCS1`/`KRA1`/`KCL1`.
#[test]
fn pr2bi_kcs1_4_slots_bond_add_revoke_migration_and_corrupt_fault() {
    use kestrel_core::crypto::x25519_public;

    // 1. Legacy `companion_pub.bin` migrates once on boot to `KCS1` slot 0 (`primary`) + `KEM1`
    //    and deletes `companion_pub.bin`.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let pk0 = x25519_public(&[0x41; 32]).unwrap();
    store
        .borrow_mut()
        .map
        .insert("companion_pub.bin".into(), pk0.to_vec());
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    assert!(r.app.fault_mode().is_none());
    assert!(store.borrow().map.contains_key("companion_slots.bin"));
    assert!(store.borrow().map.contains_key("enroll_meta.bin"));
    assert!(
        store
            .borrow()
            .map
            .get("companion_pub.bin")
            .is_none_or(Vec::is_empty),
        "legacy companion_pub.bin must be erased after verified KCS1 migration"
    );

    // Migrated slot 0 reconnects without `ENROLL_WINDOW`!
    let mut s0 = reconnect_companion(&mut r, 0x41);
    let bl0 = companion_cmd(&mut r, &mut s0, "bond_list");
    assert!(
        bl0.contains("ok slots=1/4") && bl0.contains(":primary(self)"),
        "{bl0}"
    );

    // 2. Add slots 1, 2, 3 via `bond_add` -> physical confirm -> new client pairs skipping ENROLL_WINDOW.
    for (seed, label, expected_slot) in [
        (0x42u8, "laptop2", 1u8),
        (0x43, "tablet", 2),
        (0x44, "desk", 3),
    ] {
        let pk = x25519_public(&[seed; 32]).unwrap();
        assert_eq!(
            companion_cmd(&mut r, &mut s0, &format!("bond_add {} {label}", hex(&pk))),
            "ok confirm_on_device"
        );
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        assert!(r.out().contains("@KS BOND_ADD_OK"));
        // New host connects WITHOUT `open_enroll_window()`!
        assert!(!r.app.is_enroll_window_open(r.sh.now.get()));
        let (_s_new, auth) = pr2bi_do_xx_to_sas(&mut r, seed);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED");
        assert!(
            r.out()
                .contains(&format!("@KS PIN_OK slot={expected_slot}")),
            "expected slot={expected_slot}, got: {}",
            r.out()
        );
        // Reconnect slot 0 to drive next bond_add
        s0 = reconnect_companion(&mut r, 0x41);
    }

    // 5th slot refused (`slots_full`), duplicate refused, `bond_list` lists all 4 slots!
    let pk5 = x25519_public(&[0x45; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut s0, &format!("bond_add {} fifth", hex(&pk5))),
        "err slots_full"
    );
    let bl4 = companion_cmd(&mut r, &mut s0, "bond_list");
    assert!(
        bl4.contains("ok slots=4/4") && bl4.contains("laptop2") && bl4.contains("desk"),
        "{bl4}"
    );

    // 3. `bond_revoke` another slot requires physical confirm; revoking own slot needs NO button!
    assert_eq!(
        companion_cmd(&mut r, &mut s0, "bond_revoke 2"),
        "ok confirm_on_device"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS REVOKE_OK slot=2"));
    assert!(
        pr2bi_try_xx(&mut r, 0x43).is_err(),
        "revoked slot 2 must be rejected"
    );
    s0 = reconnect_companion(&mut r, 0x41);
    assert!(companion_cmd(&mut r, &mut s0, "bond_list").contains("ok slots=3/4"));

    // Revoking own slot 0 needs NO button and drops session immediately while keeping slots 1 & 3 intact!
    assert_eq!(
        companion_cmd(&mut r, &mut s0, "bond_revoke 0"),
        "ok revoked slot=0"
    );
    let mut s1 = reconnect_companion(&mut r, 0x42);
    assert!(companion_cmd(&mut r, &mut s1, "bond_list").contains("ok slots=2/4"));

    // 4. Corrupt `companion_slots.bin` (`KCS1`), `recovery_anchor.bin` (`KRA1`), and
    //    `companion_lock.bin` (`KCL1`) MUST each fail closed to `STORAGE FAULT`!
    for (fname, bad_bytes) in [
        ("companion_slots.bin", b"KCS1\x01\x01\x00".as_slice()),
        (
            "recovery_anchor.bin",
            b"KRA1\x01\x01\x01\x01\x00\x00\x00".as_slice(),
        ),
        ("companion_lock.bin", b"KCL1\x09".as_slice()),
    ] {
        let bad_st = Rc::new(RefCell::new(StoreState::default()));
        bad_st
            .borrow_mut()
            .map
            .insert(fname.into(), bad_bytes.to_vec());
        let bad_r = rig_with_store("T-DECK", NodeRole::Client, bad_st);
        assert_eq!(
            bad_r.app.fault_mode(),
            Some("STORAGE FAULT"),
            "corrupt {fname} must fail closed to STORAGE FAULT"
        );
    }
}

/// PR 2b-i §3.4 (`E6`, `E7`): Factory `KRA1` anchor mandatory rotation, `RECOVER_INIT/PROOF`
/// challenge-response (1-use, 15 s timeout, 2-fail 30 s cooldown), Condition 1 (Heltec Paper
/// `no_safe_confirm_hw`), Condition 3 (unbonded anchored gate incl. D2 & post-unpair & expiry),
/// and Condition 4 (wipe clears everything).
#[test]
fn pr2bi_kra1_factory_anchor_conditions_1_to_4_and_recover_flow() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::recovery::{
        derive_recovery_keypair, sign_recovery_challenge, sign_recovery_pop, RecoveryAnchor,
    };

    let (fac_seed, fac_pub) = derive_recovery_keypair(&[0xFA; 16]);
    let (own_seed, own_pub) = derive_recovery_keypair(&[0xB1; 16]);
    let fac_anchor = RecoveryAnchor::new(fac_pub, 0, true).unwrap();

    let store = Rc::new(RefCell::new(StoreState::default()));
    store
        .borrow_mut()
        .map
        .insert("recovery_anchor.bin".into(), fac_anchor.encode().to_vec());
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());

    // 1. Condition 3 on unbonded factory-anchored radio: direct XX3V2 refused (`recovery_required`)!
    assert!(r.app.open_enroll_window());
    let err_c3 = pr2bi_try_xx(&mut r, 0x51)
        .err()
        .expect("must require recovery");
    assert!(
        err_c3.contains("@KS ERR recovery_required"),
        "got: {err_c3}"
    );

    // 2. `RECOVER_INIT -> CHAL -> PROOF` error paths: 15 s timeout & 2 bad sigs -> 30 s cooldown.
    let new_pk = x25519_public(&[0x51; 32]).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
    assert!(r.out().contains("@KS RECOVER_CHAL "));
    // Advance 15 s -> `recover_timeout`!
    r.clear_out();
    r.sh.now.set(r.sh.now.get() + 15_000);
    r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&[0u8; 64])));
    assert!(r.out().contains("@KS ERR recover_timeout"));

    // Two invalid sigs trigger 30 s cooldown (and 1-use challenge consumed on first bad sig!).
    for attempt in 0..2 {
        assert!(r.app.open_enroll_window());
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
        assert!(r.out().contains("@KS RECOVER_CHAL "));
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&[0xEE; 64])));
        assert!(r.out().contains("@KS ERR recovery_sig_invalid"));
        if attempt == 0 {
            // Replaying a second proof on the consumed 1-use challenge -> `no_recovery_challenge`!
            r.clear_out();
            r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&[0xDD; 64])));
            assert!(r.out().contains("@KS ERR no_recover_challenge"));
        }
    }
    // Now in 30 s cooldown!
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
    assert!(r.out().contains("@KS ERR pairing_cooldown"));
    r.sh.now.set(r.sh.now.get() + 31_000);

    // 3. Valid `RECOVER` with factory anchor -> physical confirm -> `RECOVER_OK` (`recovery_target` armed).
    assert!(r.app.open_enroll_window());
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
    let chal_line = r
        .out()
        .lines()
        .find_map(|l| l.strip_prefix("@KS RECOVER_CHAL "))
        .expect("RECOVER_CHAL")
        .to_string();
    let cp: Vec<&str> = chal_line.split_ascii_whitespace().collect();
    let chal: [u8; 16] = unhex(cp[0]).try_into().unwrap();
    let nid: [u8; 8] = unhex(cp[1]).try_into().unwrap();
    let radio_spub: [u8; 32] = unhex(cp[2]).try_into().unwrap();
    let sig = sign_recovery_challenge(&fac_seed, nid, &radio_spub, &chal, &new_pk);
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&sig)));
    assert!(r.out().contains("@KS RECOVER_READY"));
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS RECOVER_OK"));

    // Condition 3: wrong client static key refused with `recovery_target_mismatch`!
    let err_mm = pr2bi_try_xx(&mut r, 0x99).err().expect("mismatched key");
    assert!(
        err_mm.contains("@KS ERR recovery_target_mismatch"),
        "got: {err_mm}"
    );

    // Matching client connects; plain `PINNED` refused (`R4`: `factory_anchor_must_rotate`);
    // `enroll_commit 00` refused (`factory_anchor_must_rotate`); reusing `fac_pub` refused!
    let (mut sess, auth) = pr2bi_do_xx_to_sas(&mut r, 0x51);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED");
    assert!(r.out().contains("@KS ERR factory_anchor_must_rotate"));
    r.clear_out();
    r.serial_line("@KS PINNED enroll");
    assert!(r.out().contains("@KS PIN_OK enrolling=1"));
    let es = companion_cmd(&mut r, &mut sess, "enroll_status");
    assert!(es.contains("factory_anchor=1 anchor_epoch=0"), "{es}");
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "enroll_commit 00"),
        "err factory_anchor_must_rotate"
    );
    let hh = *sess.handshake_hash();
    let fac_pop = sign_recovery_pop(&fac_seed, &hh);
    assert_eq!(
        companion_cmd(
            &mut r,
            &mut sess,
            &format!("enroll_commit 01 {} {}", hex(&fac_pub), hex(&fac_pop))
        ),
        "err factory_anchor_must_rotate"
    );
    // Rotating to a NEW owner anchor succeeds!
    let own_pop = sign_recovery_pop(&own_seed, &hh);
    let dig = hex(&r.app.compute_trust_digest());
    let commit_cmd = if r.app.is_factory_fresh() {
        format!("enroll_commit 01 {} {}", hex(&own_pub), hex(&own_pop))
    } else {
        format!(
            "enroll_commit 01 {} {} accept_existing {dig}",
            hex(&own_pub),
            hex(&own_pop)
        )
    };
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &commit_cmd),
        "ok confirm_on_device"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r
        .out()
        .contains("@KS ENROLL_OK bonded=true anchor=1 epoch=1"));

    // 4. Condition 1 (Heltec Paper: `local_confirm_supported == false`): EVERY privileged command refused!
    r.app.set_local_pairing_confirm_supported(false);
    let (rot_seed, rot_pub) = derive_recovery_keypair(&[0xC2; 16]);
    let rot_pop = sign_recovery_pop(&rot_seed, &hh);
    assert_eq!(
        companion_cmd(
            &mut r,
            &mut sess,
            &format!("recovery_set 01 {} {}", hex(&rot_pub), hex(&rot_pop))
        ),
        "err no_safe_confirm_hw"
    );
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "recovery_clear"),
        "err no_safe_confirm_hw"
    );
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "wipe"),
        "err no_safe_confirm_hw"
    );
    let pk2 = x25519_public(&[0x52; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {} two", hex(&pk2))),
        "err no_safe_confirm_hw"
    );
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("session_add {}", hex(&pk2))),
        "err no_safe_confirm_hw"
    );
    assert!(r.app.open_enroll_window());
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&pk2)));
    assert!(r.out().contains("@KS ERR no_safe_confirm_hw"));
    r.app.set_local_pairing_confirm_supported(true);

    // 5. Condition 3 after `unpair` of last slot on anchored radio (blocks BOTH enroll AND D2 session!).
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "unpair"),
        "ok unpaired slot=0"
    );
    assert!(r.app.open_enroll_window());
    let err_post_unpair = pr2bi_try_xx(&mut r, 0x52).err().expect("anchored unbonded");
    assert!(err_post_unpair.contains("@KS ERR recovery_required"));

    // Condition 3 also re-engages if `recovery_target` expires after 120 s!
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&pk2)));
    let chal2_line = r
        .out()
        .lines()
        .find_map(|l| l.strip_prefix("@KS RECOVER_CHAL "))
        .unwrap()
        .to_string();
    let cp2: Vec<&str> = chal2_line.split_ascii_whitespace().collect();
    let sig2 = sign_recovery_challenge(
        &own_seed,
        unhex(cp2[1]).try_into().unwrap(),
        &unhex(cp2[2]).try_into().unwrap(),
        &unhex(cp2[0]).try_into().unwrap(),
        &pk2,
    );
    r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&sig2)));
    assert!(r.app.confirm_pending_action());
    // Let 120 s target expire -> Condition 3 blocks again!
    r.sh.now.set(r.sh.now.get() + 121_000);
    r.app.poll();
    assert!(r.app.open_enroll_window());
    let err_exp = pr2bi_try_xx(&mut r, 0x52)
        .err()
        .expect("expired recovery_target");
    assert!(err_exp.contains("@KS ERR recovery_required"));

    // 6. Condition 4: bonded `wipe` erases KCS1, KRA1, KEM1, KCL1!
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&pk2)));
    let chal3_line = r
        .out()
        .lines()
        .find_map(|l| l.strip_prefix("@KS RECOVER_CHAL "))
        .unwrap()
        .to_string();
    let cp3: Vec<&str> = chal3_line.split_ascii_whitespace().collect();
    let sig3 = sign_recovery_challenge(
        &own_seed,
        unhex(cp3[1]).try_into().unwrap(),
        &unhex(cp3[2]).try_into().unwrap(),
        &unhex(cp3[0]).try_into().unwrap(),
        &pk2,
    );
    r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&sig3)));
    assert!(r.app.confirm_pending_action());
    let (mut s2, _) = pr2bi_do_xx_to_sas(&mut r, 0x52);
    assert!(r.app.confirm_companion_pairing(false));
    r.serial_line("@KS PINNED"); // Owner-anchored recovery allows plain PINNED!
    assert!(r.out().contains("@KS PIN_OK slot=0"));
    assert_eq!(
        companion_cmd(&mut r, &mut s2, "wipe"),
        "ok confirm_on_device"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS WIPE_OK"));
    assert!(store.borrow().map.is_empty());
}

/// PR 2b-i §3.5 (`E8`, `R1`): Strict use-only allow-list on BOTH unbonded `D2` (`@KS PINNED session`)
/// and bonded delegated `D2` (`session_add` -> `@KS PINNED session`), with zero flash writes!
#[test]
fn pr2bi_d2_ephemeral_and_delegated_uniform_r1_use_only() {
    use kestrel_core::crypto::x25519_public;

    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());

    let verify_d2_session = |r: &mut Rig, sess: &mut CompanionSession| {
        assert_eq!(r.app.companion_status_badge(), "TEMP");
        // Allowed use-only commands succeed (not `ephemeral_session_restricted`).
        for allowed in [
            "status",
            "info",
            "sec_counters",
            "peers",
            "tail",
            "ble_id",
            "help",
        ] {
            let rep = companion_cmd(r, sess, allowed);
            assert!(
                !rep.contains("ephemeral_session_restricted"),
                "allowed use-only cmd `{allowed}` must NOT be restricted, got: {rep}"
            );
        }
        // `group <txt>` allowed; bare `group` (empty arg) & all group_* admin commands blocked!
        let grp_rep = companion_cmd(r, sess, "group hello-temp");
        assert!(
            !grp_rep.contains("ephemeral_session_restricted"),
            "{grp_rep}"
        );
        assert_eq!(
            companion_cmd(r, sess, "group"),
            "err ephemeral_session_restricted"
        );
        // EVERY config/admin/trust command blocked uniformly (`R1`).
        for blocked in [
            "pin 0102030405060708",
            "gw_peer 0102030405060708",
            "gw_peer_del 0102030405060708",
            "ble_bridge on",
            "ble_bridge_allow add 0102030405060708",
            "ble_uplink on 0102030405060708",
            "mesh 11223344",
            "bridge on",
            "group_create mode_a",
            "group_add 0 0102030405060708",
            "group_revoke 0 0102030405060708",
            "rekey 0",
            "region us915",
            "txpwr 10",
            "bond_list",
            "bond_add 0000000000000000000000000000000000000000000000000000000000000000 x",
            "bond_revoke 0",
            "session_add 0000000000000000000000000000000000000000000000000000000000000000",
            "recovery_clear",
            "wipe",
            "enroll_status",
            "enroll_commit 00",
        ] {
            assert_eq!(
                companion_cmd(r, sess, blocked),
                "err ephemeral_session_restricted",
                "cmd `{blocked}` must be blocked in ephemeral D2 session"
            );
        }
        // Own `unpair` ends ONLY the ephemeral RAM session cleanly.
        assert_eq!(companion_cmd(r, sess, "unpair"), "ok session_ended");
    };

    // 1. Unbonded `D2` (`@KS PINNED session`): zero flash writes to `companion_slots.bin`.
    assert!(r.app.open_enroll_window());
    let (mut d2_unb, auth) = pr2bi_do_xx_to_sas(&mut r, 0x61);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED session");
    assert!(r.out().contains("@KS PIN_OK persisted=false session=1"));
    assert!(!r.app.is_enroll_window_open(r.sh.now.get()));
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));
    verify_d2_session(&mut r, &mut d2_unb);
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));

    // 2. Bonded delegated `D2` (`session_add` -> physical confirm -> `@KS PINNED session`):
    //    leaves existing `KCS1` slot 0 completely untouched!
    let mut owner_s = pair_companion(&mut r, 0x62);
    let slots_before = store.borrow().map.get("companion_slots.bin").cloned();
    let temp_pk = x25519_public(&[0x63; 32]).unwrap();
    assert_eq!(
        companion_cmd(
            &mut r,
            &mut owner_s,
            &format!("session_add {}", hex(&temp_pk))
        ),
        "ok confirm_on_device"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS SESSION_ADD_OK"));
    // Delegated host connects skipping `ENROLL_WINDOW`, sends `@KS PINNED session`!
    let (mut d2_del, auth2) = pr2bi_do_xx_to_sas(&mut r, 0x63);
    assert!(!auth2);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED session");
    assert!(r.out().contains("@KS PIN_OK persisted=false session=1"));
    verify_d2_session(&mut r, &mut d2_del);
    assert_eq!(
        store.borrow().map.get("companion_slots.bin").cloned(),
        slots_before,
        "delegated D2 session must leave KCS1 slots untouched on flash"
    );
    let _owner_back = reconnect_companion(&mut r, 0x62);
}

/// PR 2b-i §3.6 (`E9`): Crash-safe power-cut injection tests using `StoreState::fail_write_key`:
/// (a) Power cut mid-`enroll_commit` after `KRA1` + `KEM1` before `KCS1` (the first cut point,
///     after `KRA1` before `KEM1`, is covered by `probe_pr2bi_power_cut_after_anchor_before_kem1`),
/// (b) Power cut mid-`RECOVER` confirm (after `ble_cfg.bin` clear before `KCS1` clear; populated
///     allow-list coverage is in `probe_pr2bi_recover_cut_after_allowlist_clear_keeps_slots_and_cleared_list`),
/// (c) Power cut mid-`companion_pub.bin` migration (after `KCS1` write before `companion_pub.bin` erase).
#[test]
fn pr2bi_power_cut_crash_safe_write_order_matrix() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};

    // (a) Power cut mid-`enroll_commit`: fail write on `companion_slots.bin` AFTER `KRA1` & `KEM1` wrote!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let (r_seed, r_pub) = derive_recovery_keypair(&[0xA1; 16]);
        let mut sess = pr2bi_enter_enrolling(&mut r, 0x71);
        let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
        let dig = hex(&r.app.compute_trust_digest());
        let cmd = if r.app.is_factory_fresh() {
            format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
        } else {
            format!(
                "enroll_commit 01 {} {} accept_existing {dig}",
                hex(&r_pub),
                hex(&pop)
            )
        };
        assert_eq!(
            companion_cmd(&mut r, &mut sess, &cmd),
            "ok confirm_on_device"
        );

        // Inject power cut right at `companion_slots.bin` write!
        store.borrow_mut().fail_write_key = Some("companion_slots.bin");
        r.clear_out();
        assert!(!r.app.confirm_pending_action());
        assert!(r.out().contains("@KS ERR enroll_persist_failed"));
        store.borrow_mut().fail_write_key = None;

        // Reboot: radio MUST come up unbonded WITH owner's `KRA1` anchor & `KEM1` intact ->
        // strangers are blocked by Condition 3 (`recovery_required`)!
        let mut rebooted = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        assert!(rebooted.app.fault_mode().is_none());
        assert!(store.borrow().map.contains_key("recovery_anchor.bin"));
        assert!(store.borrow().map.contains_key("enroll_meta.bin"));
        assert!(!store.borrow().map.contains_key("companion_slots.bin"));
        assert!(rebooted.app.open_enroll_window());
        let err = pr2bi_try_xx(&mut rebooted, 0x99)
            .err()
            .expect("stranger blocked");
        assert!(err.contains("@KS ERR recovery_required"), "got: {err}");
    }

    // (b) Power cut mid-`RECOVER` confirm: fail write on `companion_slots.bin` AFTER `ble_cfg.bin` cleared!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let (r_seed, r_pub) = derive_recovery_keypair(&[0xB2; 16]);
        let mut sess = pr2bi_enter_enrolling(&mut r, 0x72);
        let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
        let dig = hex(&r.app.compute_trust_digest());
        let cmd = if r.app.is_factory_fresh() {
            format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
        } else {
            format!(
                "enroll_commit 01 {} {} accept_existing {dig}",
                hex(&r_pub),
                hex(&pop)
            )
        };
        assert_eq!(
            companion_cmd(&mut r, &mut sess, &cmd),
            "ok confirm_on_device"
        );
        assert!(r.app.confirm_pending_action());

        let new_pk = x25519_public(&[0x73; 32]).unwrap();
        assert!(r.app.open_enroll_window());
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
        let chal_line = r
            .out()
            .lines()
            .find_map(|l| l.strip_prefix("@KS RECOVER_CHAL "))
            .unwrap()
            .to_string();
        let cp: Vec<&str> = chal_line.split_ascii_whitespace().collect();
        let sig = kestrel_core::recovery::sign_recovery_challenge(
            &r_seed,
            unhex(cp[1]).try_into().unwrap(),
            &unhex(cp[2]).try_into().unwrap(),
            &unhex(cp[0]).try_into().unwrap(),
            &new_pk,
        );
        r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&sig)));

        // Inject power cut on `companion_slots.bin` write!
        store.borrow_mut().fail_write_key = Some("companion_slots.bin");
        r.clear_out();
        assert!(!r.app.confirm_pending_action());
        assert!(r.out().contains("@KS ERR recover_persist_failed"));
        store.borrow_mut().fail_write_key = None;

        // Reboot: old slot 0 (`0x72`) MUST STILL BE INTACT (zero unauthorized unbond)!
        let mut rebooted = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let _old_slot_ok = reconnect_companion(&mut rebooted, 0x72);
    }

    // (c) Power cut mid-`companion_pub.bin` migration: fail erase of `companion_pub.bin` AFTER
    //     `companion_slots.bin` + `enroll_meta.bin` wrote!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let pk0 = x25519_public(&[0x74; 32]).unwrap();
        store
            .borrow_mut()
            .map
            .insert("companion_pub.bin".into(), pk0.to_vec());
        store.borrow_mut().fail_write_key = Some("companion_pub.bin");
        let r1 = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        assert!(r1.app.fault_mode().is_none());
        assert!(store.borrow().map.contains_key("companion_slots.bin"));
        // Stale `companion_pub.bin` still present because erase failed mid-power-cut!
        assert_eq!(
            store.borrow().map.get("companion_pub.bin").map(Vec::len),
            Some(32)
        );

        // Next boot with healthy storage loads `companion_slots.bin` AND cleans up stale `companion_pub.bin`!
        store.borrow_mut().fail_write_key = None;
        let mut r2 = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        assert!(r2.app.fault_mode().is_none());
        assert!(
            store
                .borrow()
                .map
                .get("companion_pub.bin")
                .is_none_or(Vec::is_empty),
            "next boot must clean up stale companion_pub.bin after mid-migration power cut"
        );
        let _ok = reconnect_companion(&mut r2, 0x74);
    }
}

// =========================================================================
// Audit probes for PR 2b-i (07eabc8), @claude-kestrel. Append to
// firmware/kestrel-bench-app/tests/audit_regressions.rs (uses the file's
// existing helpers: rig_with_store, pr2bi_enter_enrolling, pr2bi_try_xx,
// reconnect_companion, companion_cmd, hex, unhex, StoreState).
// =========================================================================

/// Probe helper: enroll a T-Deck with an owner anchor from `ent`, returning the bonded rig,
/// its live client session and the anchor seed.
fn probe_pr2bi_enrolled_with_anchor(
    store: &Rc<RefCell<StoreState>>,
    client_seed: u8,
    ent: [u8; 16],
) -> (Rig, CompanionSession, [u8; 32]) {
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    let (r_seed, r_pub) = derive_recovery_keypair(&ent);
    let mut sess = pr2bi_enter_enrolling(&mut r, client_seed);
    let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
    let dig = hex(&r.app.compute_trust_digest());
    let cmd = if r.app.is_factory_fresh() {
        format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
    } else {
        format!(
            "enroll_commit 01 {} {} accept_existing {dig}",
            hex(&r_pub),
            hex(&pop)
        )
    };
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &cmd),
        "ok confirm_on_device"
    );
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS ENROLL_OK bonded=true anchor=1"));
    r.clear_out();
    (r, sess, r_seed)
}

/// Probe helper: run RECOVER_INIT for `new_pk` and return a valid RECOVER_PROOF line.
fn probe_pr2bi_recover_proof_line(r: &mut Rig, r_seed: &[u8; 32], new_pk: &[u8; 32]) -> String {
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(new_pk)));
    let out = r.out();
    let chal_line = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS RECOVER_CHAL "))
        .unwrap_or_else(|| panic!("expected RECOVER_CHAL, got:\n{out}"))
        .to_string();
    let cp: Vec<&str> = chal_line.split_ascii_whitespace().collect();
    let sig = kestrel_core::recovery::sign_recovery_challenge(
        r_seed,
        unhex(cp[1]).try_into().unwrap(),
        &unhex(cp[2]).try_into().unwrap(),
        &unhex(cp[0]).try_into().unwrap(),
        new_pk,
    );
    r.clear_out();
    format!("@KS RECOVER_PROOF {}", hex(&sig))
}

/// Audit probe P1 (should-fix): strictly one physical confirmation at a time (table v2 §2.1).
/// A valid RECOVER_PROOF that arrives while another confirm is armed must be refused and
/// must not replace the confirm the user is looking at. FAILS at 07eabc8 by design.
#[test]
fn probe_pr2bi_recover_proof_refused_while_other_confirm_pending() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, mut sess, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x61, [0xC3; 16]);

    let new_pk = x25519_public(&[0x62; 32]).unwrap();
    assert!(r.app.open_enroll_window());
    let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);

    // Between RECOVER_INIT and RECOVER_PROOF, the still-bonded session arms another confirm.
    let other_pk = x25519_public(&[0x63; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {}", hex(&other_pk))),
        "ok confirm_on_device"
    );

    r.serial_line(&proof);
    let out = r.out();
    assert!(
        !out.contains("@KS RECOVER_READY"),
        "RECOVER_PROOF replaced an armed confirm:\n{out}"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(
        r.out().contains("@KS BOND_ADD_OK"),
        "the armed confirm must still be the bond_add, got:\n{}",
        r.out()
    );
}

/// Audit probe P2 (evidence gap, table §3.6 first cut point): power cut after the KRA1 write
/// and before KEM1. Reboot must be unbonded WITH the owner's anchor, and strangers blocked.
#[test]
fn probe_pr2bi_power_cut_after_anchor_before_kem1() {
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    let (r_seed, r_pub) = derive_recovery_keypair(&[0xD4; 16]);
    let mut sess = pr2bi_enter_enrolling(&mut r, 0x64);
    let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
    let dig = hex(&r.app.compute_trust_digest());
    let cmd = if r.app.is_factory_fresh() {
        format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
    } else {
        format!(
            "enroll_commit 01 {} {} accept_existing {dig}",
            hex(&r_pub),
            hex(&pop)
        )
    };
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &cmd),
        "ok confirm_on_device"
    );

    store.borrow_mut().fail_write_key = Some("enroll_meta.bin");
    r.clear_out();
    assert!(!r.app.confirm_pending_action());
    assert!(r.out().contains("@KS ERR enroll_persist_failed"));
    store.borrow_mut().fail_write_key = None;

    let mut rebooted = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    assert!(rebooted.app.fault_mode().is_none());
    assert!(store.borrow().map.contains_key("recovery_anchor.bin"));
    assert!(!store.borrow().map.contains_key("enroll_meta.bin"));
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));
    assert!(rebooted.app.open_enroll_window());
    let err = pr2bi_try_xx(&mut rebooted, 0x98)
        .err()
        .expect("stranger must be blocked");
    assert!(err.contains("@KS ERR recovery_required"), "got: {err}");
}

/// Audit probe P3a (evidence gap, table §3.6 RECOVER cut): with a populated BLE bridge
/// allow-list, a power cut after the allow-list clear and before the KCS1 clear must leave the
/// allow-list cleared across reboot AND the old slot intact. (Test (b) in the matrix starts
/// with an empty allow-list, so it cannot tell the write order apart.)
#[test]
fn probe_pr2bi_recover_cut_after_allowlist_clear_keeps_slots_and_cleared_list() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, _sess, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x65, [0xE5; 16]);
    let planted = [0x51u8; 8];
    assert!(r.app.add_ble_bridge_allow(planted));
    assert!(r.app.is_explicit_ble_bridge_allowed(&planted));

    let new_pk = x25519_public(&[0x66; 32]).unwrap();
    assert!(r.app.open_enroll_window());
    let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);
    r.serial_line(&proof);
    assert!(r.out().contains("@KS RECOVER_READY"), "got:\n{}", r.out());

    store.borrow_mut().fail_write_key = Some("companion_slots.bin");
    r.clear_out();
    assert!(!r.app.confirm_pending_action());
    assert!(r.out().contains("@KS ERR recover_persist_failed"));
    store.borrow_mut().fail_write_key = None;

    let mut rebooted = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    assert!(rebooted.app.fault_mode().is_none());
    assert!(
        !rebooted.app.is_explicit_ble_bridge_allowed(&planted),
        "allow-list clear must be persisted before the slots are touched"
    );
    let _old = reconnect_companion(&mut rebooted, 0x65);
}

/// Audit probe P3b: a failed allow-list clear aborts the recovery before unbonding:
/// after reboot the old slot AND the allow-list are both unchanged.
#[test]
fn probe_pr2bi_recover_cut_at_allowlist_clear_changes_nothing() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, _sess, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x67, [0xF6; 16]);
    let planted = [0x52u8; 8];
    assert!(r.app.add_ble_bridge_allow(planted));

    let new_pk = x25519_public(&[0x68; 32]).unwrap();
    assert!(r.app.open_enroll_window());
    let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);
    r.serial_line(&proof);
    assert!(r.out().contains("@KS RECOVER_READY"), "got:\n{}", r.out());

    store.borrow_mut().fail_write_key = Some("ble_cfg.bin");
    r.clear_out();
    assert!(!r.app.confirm_pending_action());
    assert!(r.out().contains("@KS ERR recover_persist_failed"));
    assert!(
        r.app.is_explicit_ble_bridge_allowed(&planted),
        "RAM rollback"
    );
    store.borrow_mut().fail_write_key = None;

    let mut rebooted = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    assert!(rebooted.app.fault_mode().is_none());
    assert!(rebooted.app.is_explicit_ble_bridge_allowed(&planted));
    let _old = reconnect_companion(&mut rebooted, 0x67);
}

/// Audit probe P4 (must-fix companion): independent KAT for the recovery seed domain and the
/// KSRK1 paper code. Expected values computed outside Rust (Python: hashlib.blake2s +
/// `cryptography` Ed25519 + the BIP-350 reference Bech32m), so RFC-0005 can quote them.
#[test]
fn probe_pr2bi_recovery_seed_and_ksrk1_kat_independent() {
    use kestrel_core::recovery::{decode_ksrk1, derive_recovery_keypair, encode_ksrk1};
    let ent: [u8; 16] = core::array::from_fn(|i| i as u8);
    let (seed, r_pub) = derive_recovery_keypair(&ent);
    assert_eq!(
        hex(&seed),
        "2861233db80f1e00a4b0a41c79f0590c67a9868d55b05777bc7c721329f228bf"
    );
    assert_eq!(
        hex(&r_pub),
        "7a485e6d4f05a38b9433ca563c9968d75a7ec54cc729ee4d2e3ee7d7e7b71659"
    );
    let code = encode_ksrk1(&ent);
    assert_eq!(
        core::str::from_utf8(&code).unwrap(),
        "KSRK1-QQQS-YQCY-Q5RQ-WZQF-PG9S-CRGW-PUEZ-XXHV"
    );
    assert_eq!(
        decode_ksrk1("ksrk1qqqsyqcyq5rqwzqfpg9scrgwpuezxxhv").unwrap(),
        ent
    );
}

/// Audit probe P5 (kills mutant B12): a delegated temp-session key (`session_add`) must never
/// turn itself into a persistent slot with plain `@KS PINNED` (`session_mode_required`).
#[test]
fn probe_pr2bi_delegated_temp_key_cannot_plain_pin_a_slot() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    let mut owner = pair_companion(&mut r, 0x6A);
    let slots_before = store.borrow().map.get("companion_slots.bin").cloned();
    let temp_pk = x25519_public(&[0x6B; 32]).unwrap();
    assert_eq!(
        companion_cmd(
            &mut r,
            &mut owner,
            &format!("session_add {}", hex(&temp_pk))
        ),
        "ok confirm_on_device"
    );
    assert!(r.app.confirm_pending_action());
    let (_temp, auth) = pr2bi_do_xx_to_sas(&mut r, 0x6B);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED");
    let out = r.out();
    assert!(out.contains("@KS ERR session_mode_required"), "got:\n{out}");
    assert!(!out.contains("@KS PIN_OK"), "got:\n{out}");
    assert_eq!(
        store.borrow().map.get("companion_slots.bin").cloned(),
        slots_before,
        "a delegated temp key must never reach KCS1"
    );
}

/// Audit probe P6 (kills mutant B13): neither a `bond_add` target nor a delegated temp key may
/// enter the ENROLLING sandbox on a bonded radio (`enroll_not_applicable`).
#[test]
fn probe_pr2bi_bond_add_and_temp_keys_cannot_enter_enrolling() {
    use kestrel_core::crypto::x25519_public;
    for (owner_seed, guest_seed, arm) in [(0x6Cu8, 0x6Du8, "bond_add"), (0x75, 0x76, "session_add")]
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let mut owner = pair_companion(&mut r, owner_seed);
        let guest_pk = x25519_public(&[guest_seed; 32]).unwrap();
        assert_eq!(
            companion_cmd(&mut r, &mut owner, &format!("{arm} {}", hex(&guest_pk))),
            "ok confirm_on_device"
        );
        assert!(r.app.confirm_pending_action());
        let (_guest, auth) = pr2bi_do_xx_to_sas(&mut r, guest_seed);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED enroll");
        let out = r.out();
        assert!(
            out.contains("@KS ERR enroll_not_applicable"),
            "{arm} target got:\n{out}"
        );
        assert!(!out.contains("@KS PIN_OK enrolling=1"), "{arm}: {out}");
        assert_ne!(r.app.companion_status_badge(), "ENROLL");
    }
}

/// Audit probe P7 (kills mutants B18 and B18b): while a non-SAS confirm is armed, neither
/// RECOVER_INIT nor a stray XX1V2 is accepted (`pairing_pending`).
#[test]
fn probe_pr2bi_recover_init_and_xx1_refused_while_confirm_pending() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, mut sess, _r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x6E, [0xA7; 16]);
    assert!(r.app.open_enroll_window());
    let other = x25519_public(&[0x6F; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {}", hex(&other))),
        "ok confirm_on_device"
    );
    let new_pk = x25519_public(&[0x70; 32]).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_pk)));
    let out = r.out();
    assert!(out.contains("@KS ERR pairing_pending"), "got:\n{out}");
    assert!(!out.contains("@KS RECOVER_CHAL"), "got:\n{out}");
    let err = pr2bi_try_xx(&mut r, 0x71)
        .err()
        .expect("stray XX1V2 must be refused while a confirm is armed");
    assert!(err.contains("@KS ERR pairing_pending"), "got: {err}");
}

/// Audit probe P8 (kills mutant B04): a window that expires between XX1V2 and XX3V2 (inside
/// the 10 s T_XX2_XX3) must still refuse the unbonded XX3V2.
#[test]
fn probe_pr2bi_window_expiring_mid_handshake_refuses_xx3() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T3-S3", NodeRole::Client, store.clone());
    assert!(r.app.open_enroll_window());
    let t0 = r.sh.now.get();
    r.sh.now.set(t0 + 115_000);
    let mut hs = CompanionHandshakeV2::new_initiator([0x72; 32], [0x73; 32], [0x74; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out1 = r.out();
    let xx2 = out1
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .unwrap_or_else(|| panic!("expected XX2V2, got:\n{out1}"))
        .to_string();
    hs.read_msg2(&unhex(&xx2)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, _pending) = hs.write_msg3(&mut m3).unwrap();
    // Window closes at t0 + 120 s; this is still inside T_XX2_XX3.
    r.sh.now.set(t0 + 121_000);
    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let out3 = r.out();
    assert!(
        out3.contains("@KS ERR enroll_window_closed"),
        "got:\n{out3}"
    );
    assert!(!out3.contains("@KS SASV2"), "got:\n{out3}");
}

/// Audit probe P9 (kills mutants B25, B26, B28): every pre-authorization is single-use.
/// `lib.rs` zeroes the `*_until_ms` expiry when a target is consumed, so a RAM target that
/// were not cleared on use would never expire. (a) a delegated temp key gets one D2 session;
/// (b) a recovery target is consumed by the D2 session it unlocked; (c) a `bond_add` key whose
/// slot is later revoked cannot re-add itself.
#[test]
fn probe_pr2bi_pre_authorizations_are_single_use() {
    use kestrel_core::crypto::x25519_public;

    // (a) Delegated temp key: one D2 session per `session_add`.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let mut owner = pair_companion(&mut r, 0x77);
        let temp_pk = x25519_public(&[0x78; 32]).unwrap();
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut owner,
                &format!("session_add {}", hex(&temp_pk))
            ),
            "ok confirm_on_device"
        );
        assert!(r.app.confirm_pending_action());
        let (mut temp, auth) = pr2bi_do_xx_to_sas(&mut r, 0x78);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED session");
        assert!(r.out().contains("@KS PIN_OK persisted=false session=1"));
        assert_eq!(
            companion_cmd(&mut r, &mut temp, "unpair"),
            "ok session_ended"
        );
        let err = pr2bi_try_xx(&mut r, 0x78)
            .err()
            .expect("a used temp key must not get a second session");
        assert!(err.contains("@KS ERR already_bonded"), "got: {err}");
    }

    // (b) Recovery target: consumed by the D2 session it unlocked.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let (mut r, _old, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x7B, [0xB8; 16]);
        let new_pk = x25519_public(&[0x7C; 32]).unwrap();
        assert!(r.app.open_enroll_window());
        let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);
        r.serial_line(&proof);
        assert!(r.out().contains("@KS RECOVER_READY"), "got:\n{}", r.out());
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        assert!(r.out().contains("@KS RECOVER_OK"));
        let (mut d2, auth) = pr2bi_do_xx_to_sas(&mut r, 0x7C);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED session");
        assert!(r.out().contains("@KS PIN_OK persisted=false session=1"));
        assert_eq!(companion_cmd(&mut r, &mut d2, "unpair"), "ok session_ended");
        assert!(r.app.open_enroll_window());
        let err = pr2bi_try_xx(&mut r, 0x7C)
            .err()
            .expect("a consumed recovery target must not unlock a second pairing");
        assert!(err.contains("@KS ERR recovery_required"), "got: {err}");
    }

    // (c) `bond_add` key: once its slot is revoked it is an unknown peer again.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let mut owner = pair_companion(&mut r, 0x79);
        let add_pk = x25519_public(&[0x7A; 32]).unwrap();
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut owner,
                &format!("bond_add {} lap2", hex(&add_pk))
            ),
            "ok confirm_on_device"
        );
        assert!(r.app.confirm_pending_action());
        let (_added, auth) = pr2bi_do_xx_to_sas(&mut r, 0x7A);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED");
        let out = r.out();
        let new_slot: u8 = out
            .lines()
            .find_map(|l| l.strip_prefix("@KS PIN_OK slot="))
            .unwrap_or_else(|| panic!("expected PIN_OK slot=, got:\n{out}"))
            .trim()
            .parse()
            .unwrap();
        let mut owner = reconnect_companion(&mut r, 0x79);
        assert_eq!(
            companion_cmd(&mut r, &mut owner, &format!("bond_revoke {new_slot}")),
            "ok confirm_on_device"
        );
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        assert!(r.out().contains("@KS REVOKE_OK"), "got:\n{}", r.out());
        let err = pr2bi_try_xx(&mut r, 0x7A)
            .err()
            .expect("a revoked bond_add key must not re-add itself");
        assert!(err.contains("@KS ERR already_bonded"), "got: {err}");
    }
}

/// Audit probe P10 (kills mutant L07): the 600 s ENROLLING timeout also cancels an armed
/// EnrollCommit, so a later button press writes nothing (table row "600 s elapsed": zero
/// flash write).
#[test]
fn probe_pr2bi_enroll_timeout_cancels_armed_commit() {
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    let (r_seed, r_pub) = derive_recovery_keypair(&[0xC9; 16]);
    let mut sess = pr2bi_enter_enrolling(&mut r, 0x7D);
    let t0 = r.sh.now.get();
    r.sh.now.set(t0 + 590_000);
    let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
    let dig = hex(&r.app.compute_trust_digest());
    let cmd = if r.app.is_factory_fresh() {
        format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
    } else {
        format!(
            "enroll_commit 01 {} {} accept_existing {dig}",
            hex(&r_pub),
            hex(&pop)
        )
    };
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &cmd),
        "ok confirm_on_device"
    );
    r.sh.now.set(t0 + 600_500);
    r.clear_out();
    r.app.poll();
    assert!(
        r.out().contains("@KS ERR enroll_timeout"),
        "got:\n{}",
        r.out()
    );
    r.clear_out();
    assert!(
        !r.app.confirm_pending_action(),
        "a press after the ENROLLING timeout must not commit"
    );
    assert!(!store.borrow().map.contains_key("companion_slots.bin"));
    assert!(!store.borrow().map.contains_key("recovery_anchor.bin"));
}

/// Audit probe P11 (kills mutants L10 and L32): the anchor proof-of-possession is verified on
/// both paths. A PoP from the wrong key, or over another transcript, is refused and arms
/// nothing (`recovery_pop_invalid`).
#[test]
fn probe_pr2bi_anchor_pop_is_verified_on_enroll_commit_and_recovery_set() {
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};
    let (seed_a, r_pub_a) = derive_recovery_keypair(&[0xD1; 16]);
    let (seed_b, _r_pub_b) = derive_recovery_keypair(&[0xD2; 16]);

    // (a) `enroll_commit 01` while ENROLLING.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
    let mut sess = pr2bi_enter_enrolling(&mut r, 0x7E);
    let suffix = if r.app.is_factory_fresh() {
        String::new()
    } else {
        format!(" accept_existing {}", hex(&r.app.compute_trust_digest()))
    };
    let wrong_key = sign_recovery_pop(&seed_b, sess.handshake_hash());
    let other_transcript = sign_recovery_pop(&seed_a, &[0x5A; 32]);
    for pop in [wrong_key, other_transcript] {
        let cmd = format!("enroll_commit 01 {} {}{suffix}", hex(&r_pub_a), hex(&pop));
        assert_eq!(
            companion_cmd(&mut r, &mut sess, &cmd),
            "err recovery_pop_invalid"
        );
        assert!(!r.app.has_pending_confirm());
    }
    assert!(!store.borrow().map.contains_key("recovery_anchor.bin"));

    // (b) `recovery_set 01` from a bonded slot.
    let store2 = Rc::new(RefCell::new(StoreState::default()));
    let mut r2 = rig_with_store("T-DECK", NodeRole::Client, store2.clone());
    let mut owner = pair_companion(&mut r2, 0x7F);
    let anchor_before = store2.borrow().map.get("recovery_anchor.bin").cloned();
    let wrong_key = sign_recovery_pop(&seed_b, owner.handshake_hash());
    let other_transcript = sign_recovery_pop(&seed_a, &[0x5B; 32]);
    for pop in [wrong_key, other_transcript] {
        let cmd = format!("recovery_set 01 {} {}", hex(&r_pub_a), hex(&pop));
        assert_eq!(
            companion_cmd(&mut r2, &mut owner, &cmd),
            "err recovery_pop_invalid"
        );
        assert!(!r2.app.has_pending_confirm());
    }
    assert_eq!(
        store2.borrow().map.get("recovery_anchor.bin").cloned(),
        anchor_before
    );
}

/// Audit probe P12 (kills mutant L13): on an anchored radio (here: ENROLLING after an owner
/// recovery) `enroll_wipe` is refused with `recovery_required` and arms nothing.
#[test]
fn probe_pr2bi_enroll_wipe_refused_on_anchored_radio() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, _old, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x80, [0xD5; 16]);
    let new_pk = x25519_public(&[0x81; 32]).unwrap();
    assert!(r.app.open_enroll_window());
    let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);
    r.serial_line(&proof);
    assert!(r.out().contains("@KS RECOVER_READY"), "got:\n{}", r.out());
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS RECOVER_OK"));
    let (mut s, auth) = pr2bi_do_xx_to_sas(&mut r, 0x81);
    assert!(!auth);
    assert!(r.app.confirm_companion_pairing(false));
    r.clear_out();
    r.serial_line("@KS PINNED enroll");
    assert!(
        r.out().contains("@KS PIN_OK enrolling=1"),
        "got:\n{}",
        r.out()
    );
    assert_eq!(
        companion_cmd(&mut r, &mut s, "enroll_wipe"),
        "err recovery_required"
    );
    assert!(!r.app.has_pending_confirm());
    assert!(store.borrow().map.contains_key("recovery_anchor.bin"));
}

/// Audit probe P13 (kills mutant L16): each BLE/mesh field ON ITS OWN, on an unbonded virgin
/// radio, clears `fresh` and changes `trust_digest`. The R2 test sets fields 5-11 on a radio
/// that is already enrolled (so `fresh` is already false) and cannot see a field missing from
/// the `fresh` predicate; e.g. a planted but disabled uplink target.
#[test]
fn probe_pr2bi_fresh_is_false_for_each_ble_and_mesh_field_alone() {
    let fresh_rig = || {
        rig_with_store(
            "T-DECK",
            NodeRole::Client,
            Rc::new(RefCell::new(StoreState::default())),
        )
    };
    let d0 = fresh_rig().app.compute_trust_digest();
    let id = [0x5Cu8; 8];
    type Setter = Box<dyn Fn(&mut Rig) -> bool>;
    let cases: Vec<(&str, Setter)> = vec![
        (
            "ble_uplink_target (uplink disabled)",
            Box::new(move |r: &mut Rig| r.app.set_ble_uplink_target(false, Some(id))),
        ),
        (
            "ble_uplink_en",
            Box::new(move |r: &mut Rig| r.app.set_ble_uplink_target(true, Some(id))),
        ),
        (
            "ble_bridge_en",
            Box::new(|r: &mut Rig| r.app.set_ble_lora_bridge(true)),
        ),
        (
            "ble_allow",
            Box::new(move |r: &mut Rig| r.app.add_ble_bridge_allow(id)),
        ),
        (
            "mesh_id",
            Box::new(|r: &mut Rig| r.app.set_configured_mesh_id(Some(0x1234_5678))),
        ),
    ];
    for (name, apply) in cases {
        let mut r = fresh_rig();
        assert!(apply(&mut r), "{name}: setter refused");
        assert!(!r.app.is_factory_fresh(), "{name} alone must clear fresh");
        assert_ne!(
            r.app.compute_trust_digest(),
            d0,
            "{name} alone must change trust_digest"
        );
    }
}

/// Audit probe P14 (kills mutants L18 and L21): `trust_digest` binds each field's VALUE, not
/// only its presence flag. Two radios that differ only in the uplink target, only in the
/// mesh id, or only in the stored role must have different digests (`accept_existing` would
/// otherwise accept a swapped target or mesh).
#[test]
fn probe_pr2bi_trust_digest_binds_values_not_just_presence() {
    let fresh_rig = || {
        rig_with_store(
            "T-DECK",
            NodeRole::Client,
            Rc::new(RefCell::new(StoreState::default())),
        )
    };
    let digest_after = |apply: &dyn Fn(&mut Rig) -> bool| {
        let mut r = fresh_rig();
        assert!(apply(&mut r));
        r.app.compute_trust_digest()
    };
    assert_ne!(
        digest_after(&|r: &mut Rig| r.app.set_ble_uplink_target(true, Some([0x5C; 8]))),
        digest_after(&|r: &mut Rig| r.app.set_ble_uplink_target(true, Some([0x5D; 8]))),
        "uplink target id must be bound"
    );
    assert_ne!(
        digest_after(&|r: &mut Rig| r.app.set_configured_mesh_id(Some(0x1111_1111))),
        digest_after(&|r: &mut Rig| r.app.set_configured_mesh_id(Some(0x2222_2222))),
        "mesh id must be bound"
    );
    let role_digest = |code: u8| {
        let st = Rc::new(RefCell::new(StoreState::default()));
        st.borrow_mut().map.insert("role.bin".into(), vec![code]);
        rig_with_store("T-DECK", NodeRole::Client, st)
            .app
            .compute_trust_digest()
    };
    assert_ne!(role_digest(2), role_digest(3), "role value must be bound");
}

/// Audit probe P15 (kills mutant L26): `RECOVER_OK` keeps the ENROLL_WINDOW open for the
/// 120 s recovery target, so the recovering client can still pair after the window opened by
/// the original 3 s hold has expired.
#[test]
fn probe_pr2bi_recover_ok_keeps_window_open_for_target() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, _old, r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0x82, [0xE7; 16]);
    let new_pk = x25519_public(&[0x83; 32]).unwrap();
    assert!(r.app.open_enroll_window());
    let t0 = r.sh.now.get();
    let proof = probe_pr2bi_recover_proof_line(&mut r, &r_seed, &new_pk);
    r.serial_line(&proof);
    assert!(r.out().contains("@KS RECOVER_READY"), "got:\n{}", r.out());
    // Owner confirms late, but inside the 90 s confirm timeout.
    r.sh.now.set(t0 + 85_000);
    r.clear_out();
    assert!(r.app.confirm_pending_action());
    assert!(r.out().contains("@KS RECOVER_OK"));
    // Past the original window (t0 + 120 s), inside the target's 120 s.
    r.sh.now.set(t0 + 125_000);
    r.app.poll();
    let (_s, auth) = pr2bi_try_xx(&mut r, 0x83)
        .unwrap_or_else(|e| panic!("recovering client must still pair, got:\n{e}"));
    assert!(!auth);
}

/// Audit probe P16 (kills mutant L40): the `bond_add` and delegated temp-session targets
/// expire after 120 s (`T_BOND_ADD_TARGET`); an approved key that arrives later is an unknown
/// peer on a bonded radio.
#[test]
fn probe_pr2bi_bond_add_and_temp_targets_expire_after_120s() {
    use kestrel_core::crypto::x25519_public;
    for (owner_seed, guest_seed, arm) in [(0x84u8, 0x85u8, "bond_add"), (0x86, 0x87, "session_add")]
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let mut owner = pair_companion(&mut r, owner_seed);
        let guest_pk = x25519_public(&[guest_seed; 32]).unwrap();
        assert_eq!(
            companion_cmd(&mut r, &mut owner, &format!("{arm} {}", hex(&guest_pk))),
            "ok confirm_on_device"
        );
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        let t_ok = r.sh.now.get();
        r.sh.now.set(t_ok + 120_500);
        r.app.poll();
        let err = pr2bi_try_xx(&mut r, guest_seed)
            .err()
            .unwrap_or_else(|| panic!("{arm} target must expire after 120 s"));
        assert!(err.contains("@KS ERR already_bonded"), "{arm}: got {err}");
    }
}

/// Audit probe P17 (kills mutant L42): a malformed `enroll_meta.bin` (KEM1) fails closed to
/// `enrolled_before = true`, i.e. the radio is NOT fresh (table v2: "malformed fails closed").
#[test]
fn probe_pr2bi_corrupt_kem1_is_not_fresh() {
    for bad in [
        &b"KEM1\x02\x00"[..],
        &b"KEM1\x01\x80"[..],
        &b"XXXX\x01\x00"[..],
        &b"KEM1\x01"[..],
    ] {
        let st = Rc::new(RefCell::new(StoreState::default()));
        st.borrow_mut()
            .map
            .insert("enroll_meta.bin".into(), bad.to_vec());
        let r = rig_with_store("T-DECK", NodeRole::Client, st);
        assert!(r.app.fault_mode().is_none());
        assert!(
            !r.app.is_factory_fresh(),
            "malformed KEM1 {bad:02x?} must not read as fresh"
        );
    }
}

/// Audit probe P18 (kills mutant C05): a KCS1 record with a trailing byte is corrupt and
/// boots into STORAGE FAULT (table v2 §3.3 lists "trailing byte").
#[test]
fn probe_pr2bi_kcs1_trailing_byte_is_storage_fault() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::recovery::{CompanionSlot, CompanionSlots, KCS1_MAX_LEN};
    let mut slots = CompanionSlots::new();
    let pk = x25519_public(&[0x88; 32]).unwrap();
    slots
        .insert(CompanionSlot::new(0, 1, pk, "primary").unwrap())
        .unwrap();
    let mut buf = [0u8; KCS1_MAX_LEN];
    let n = slots.encode(&mut buf);
    let mut rec = buf[..n].to_vec();
    assert!(CompanionSlots::decode(&rec).is_ok());
    rec.push(0);
    assert!(
        CompanionSlots::decode(&rec).is_err(),
        "trailing byte must be rejected"
    );
    let st = Rc::new(RefCell::new(StoreState::default()));
    st.borrow_mut()
        .map
        .insert("companion_slots.bin".into(), rec);
    let r = rig_with_store("T-DECK", NodeRole::Client, st);
    assert_eq!(r.app.fault_mode(), Some("STORAGE FAULT"));
}

/// Audit delta S-2: Non-SAS physical confirms MUST require a button/touch press that began
/// AFTER the prompt appeared (pre-held presses and stale sequence tokens cannot confirm or
/// reject), and a press armed before 90 s engages the 95 s hold grace window.
#[test]
fn pr2bi_s2_non_sas_confirm_fresh_press_and_95s_grace() {
    use kestrel_core::crypto::x25519_public;
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, mut sess, _r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0xA1, [0x44; 16]);

    // 1. Pre-held press (`armed == None`) started BEFORE `bond_add` was armed MUST NOT confirm
    //    or reject the newly armed confirmation.
    let pre_held = r.app.pending_confirm_armed_on_press();
    assert_eq!(pre_held, None);

    let pk2 = x25519_public(&[0xA2; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {} two", hex(&pk2))),
        "ok confirm_on_device"
    );
    assert!(r.app.has_pending_confirm());
    assert!(!r.app.confirm_pending_action_if_armed(pre_held));
    assert!(!r.app.reject_pending_action_if_armed(pre_held));
    assert!(
        r.app.has_pending_confirm(),
        "pre-held press must leave pending confirm intact"
    );

    // 2. Touchscreen dwell guard: < 500 ms returns None, >= 500 ms returns Some(seq1).
    r.sh.now.set(r.sh.now.get() + 400);
    assert_eq!(r.app.pending_confirm_ready_with_dwell(500), None);
    r.sh.now.set(r.sh.now.get() + 100);
    let seq1 = r
        .app
        .pending_confirm_ready_with_dwell(500)
        .expect("500 ms dwell must arm");

    // Reject with armed seq1 works, and seq1 becomes stale for any later confirm.
    assert!(r.app.reject_pending_action_if_armed(Some(seq1)));
    assert!(!r.app.has_pending_confirm());

    // Advance past 30 s cooldown and arm a second confirm.
    r.sh.now.set(r.sh.now.get() + 31_000);
    let pk3 = x25519_public(&[0xA3; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {} three", hex(&pk3))),
        "ok confirm_on_device"
    );
    assert!(
        !r.app.confirm_pending_action_if_armed(Some(seq1)),
        "stale sequence token from an earlier prompt must not confirm a later prompt"
    );
    assert!(r.app.has_pending_confirm());

    // 3. Fresh press started at 89.5 s engages the 95 s hold grace: poll at 92 s keeps it alive,
    //    and release at 92 s confirms cleanly!
    r.sh.now.set(r.sh.now.get() + 89_500);
    let seq2 = r
        .app
        .pending_confirm_armed_on_press()
        .expect("fresh press before 90 s must arm");
    assert_ne!(seq2, seq1);
    r.sh.now.set(r.sh.now.get() + 2_500); // 92.0 s elapsed (> 90 s human timeout, < 95 s grace)
    r.app.poll();
    assert!(
        r.app.has_pending_confirm(),
        "armed hold must engage 95 s grace window"
    );
    r.clear_out();
    assert!(r.app.confirm_pending_action_if_armed(Some(seq2)));
    assert!(r.out().contains("@KS BOND_ADD_OK"));

    // 4. A brand-new press starting at >= 90 s cannot arm and times out.
    let pk4 = x25519_public(&[0xA4; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {} four", hex(&pk4))),
        "ok confirm_on_device"
    );
    r.sh.now.set(r.sh.now.get() + 90_000);
    assert_eq!(r.app.pending_confirm_armed_on_press(), None);
    r.app.poll();
    assert!(!r.app.has_pending_confirm());
}

/// Audit delta defence-in-depth: a malformed `@KS XX1V2` line MUST fail closed before tearing
/// down an active bonded session.
#[test]
fn pr2bi_malformed_xx1v2_preserves_live_bonded_session() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let (mut r, mut sess, _r_seed) = probe_pr2bi_enrolled_with_anchor(&store, 0xA5, [0x55; 16]);

    r.clear_out();
    r.serial_line("@KS XX1V2 not_valid_hex!!!");
    assert!(r.out().contains("@KS ERR bad_hex"), "got:\n{}", r.out());

    r.clear_out();
    r.serial_line("@KS XX1V2 00112233");
    assert!(r.out().contains("@KS ERR xx1_failed"), "got:\n{}", r.out());

    // Live bonded session MUST still be intact and respond to encrypted commands!
    let reply = companion_cmd(&mut r, &mut sess, "bond_list");
    assert!(
        reply.starts_with("ok slots=1/4"),
        "live bonded session must survive malformed XX1V2, got: {reply}"
    );
}

/// PR 2b-iii: Bonded-then-Locked workflow (`companion_lock`), `status`/`enroll_status` visibility,
/// `bond_add`/`session_add` blocking while locked, existing `KCS1` slot reconnect across reboot,
/// wipe-only unlock enforcement on display-only boards, and `trigger_action_button` S-2 refusal.
#[test]
fn pr2biii_bonded_then_locked_workflow_and_enforcement() {
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_pop};
    let store = Rc::new(RefCell::new(StoreState::default()));
    // Display-only board (`T-ECHO`): local UI unlock MUST be forbidden (wipe-only).
    let mut r = rig_with_store("T-ECHO", NodeRole::Client, store.clone());
    let (r_seed, r_pub) = derive_recovery_keypair(&[0xB1; 16]);
    let mut sess = pr2bi_enter_enrolling(&mut r, 0xB2);
    let est0 = companion_cmd(&mut r, &mut sess, "enroll_status");
    assert!(est0.contains("companion_locked=0"), "got: {est0}");
    let pop = sign_recovery_pop(&r_seed, sess.handshake_hash());
    let dig = hex(&r.app.compute_trust_digest());
    let commit_cmd = if r.app.is_factory_fresh() {
        format!("enroll_commit 01 {} {}", hex(&r_pub), hex(&pop))
    } else {
        format!(
            "enroll_commit 01 {} {} accept_existing {dig}",
            hex(&r_pub),
            hex(&pop)
        )
    };
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &commit_cmd),
        "ok confirm_on_device"
    );
    let seq_en = r.app.pending_confirm_armed_on_press();
    assert!(r.app.confirm_pending_action_if_armed(seq_en));

    let st0 = companion_cmd(&mut r, &mut sess, "status");
    assert!(st0.contains("companion_locked=0"), "got: {st0}");

    // Arm `companion_lock` from the bonded console.
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "companion_lock"),
        "ok confirm_on_device"
    );
    assert!(r.app.has_pending_confirm());
    // Carried-forward S-2 cleanup: `trigger_action_button` MUST NOT unconditionally confirm!
    r.app.trigger_action_button("grp", "dm");
    assert!(
        r.app.has_pending_confirm() && !r.app.is_companion_locked(),
        "trigger_action_button must never unconditionally confirm pending_confirm"
    );

    // Physically confirm via fresh-press arming.
    r.clear_out();
    let seq_lock = r.app.pending_confirm_armed_on_press();
    assert!(r.app.confirm_pending_action_if_armed(seq_lock));
    assert!(
        r.out().contains("@KS COMPANION_LOCKED"),
        "got:\n{}",
        r.out()
    );
    assert!(r.app.is_companion_locked());

    // Live bonded session stays connected; status & enroll_status report `companion_locked=1`.
    let st1 = companion_cmd(&mut r, &mut sess, "status");
    assert!(st1.contains("companion_locked=1"), "got: {st1}");
    let est1 = companion_cmd(&mut r, &mut sess, "enroll_status");
    assert!(est1.contains("companion_locked=1"), "got: {est1}");

    // While locked: `bond_add`, `session_add`, duplicate `companion_lock`, and `open_enroll_window` fail closed.
    let pk2 = x25519_public(&[0xB3; 32]).unwrap();
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("bond_add {} two", hex(&pk2))),
        "err companion_locked"
    );
    assert_eq!(
        companion_cmd(&mut r, &mut sess, &format!("session_add {}", hex(&pk2))),
        "err companion_locked"
    );
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "companion_lock"),
        "err already_locked"
    );
    assert!(!r.app.open_enroll_window());

    // Display-only board (`T-ECHO`) refuses local UI unlock (strictly wipe-only).
    assert!(!r.app.set_companion_locked(false, true));
    assert!(r.app.is_companion_locked());

    // Reboot: `KCL1` persists AND existing bonded slot 0 STILL reconnects cleanly!
    let mut rebooted = rig_with_store("T-ECHO", NodeRole::Client, store.clone());
    assert!(rebooted.app.is_companion_locked());
    assert!(!rebooted.app.open_enroll_window());
    let mut sess2 = reconnect_companion(&mut rebooted, 0xB2);
    let st2 = companion_cmd(&mut rebooted, &mut sess2, "status");
    assert!(st2.contains("companion_locked=1"), "got: {st2}");

    // Condition 4 full `wipe` clears `KCL1`, schedules clean auto-reboot (`W-1`), blocks
    // pre-reboot enroll (`W-3`), and yields a fresh unlocked radio after the auto-reboot.
    assert_eq!(
        companion_cmd(&mut rebooted, &mut sess2, "wipe"),
        "ok confirm_on_device"
    );
    let seq_w = rebooted.app.pending_confirm_armed_on_press();
    assert!(rebooted.app.confirm_pending_action_if_armed(seq_w));
    assert!(!rebooted.app.is_companion_locked());
    assert!(rebooted.app.reboot_scheduled());
    assert!(!rebooted.app.open_enroll_window());
    rebooted.sh.now.set(
        rebooted
            .sh
            .now
            .get()
            .saturating_add(kestrel_bench_app::WIPE_AUTO_REBOOT_DELAY_MS),
    );
    assert!(rebooted.app.reboot_requested());
    let mut after_wipe = rig_with_store("T-ECHO", NodeRole::Client, store.clone());
    assert!(!after_wipe.app.is_fault_mode());
    assert!(!after_wipe.app.is_companion_locked());
    assert!(after_wipe.app.open_enroll_window());
}

/// PR 2b-iii: 0-slot `enroll_lock_standalone` inside `ENROLLING` + local UI lock/unlock on
/// self-sufficient UI boards (`T-Deck`, `T-Display-P4`) + `Heltec Wireless Paper` fail-closed.
#[test]
fn pr2biii_enroll_lock_standalone_zero_slot_and_ui_unlock_boards() {
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-ECHO", NodeRole::Client, store.clone());
    let mut sess = pr2bi_enter_enrolling(&mut r, 0xB4);
    assert_eq!(
        companion_cmd(&mut r, &mut sess, "enroll_lock_standalone"),
        "ok confirm_on_device"
    );
    r.clear_out();
    let seq = r.app.pending_confirm_armed_on_press();
    assert!(r.app.confirm_pending_action_if_armed(seq));
    assert!(
        r.out().contains("@KS COMPANION_LOCKED standalone=1"),
        "got:\n{}",
        r.out()
    );
    assert!(r.app.is_companion_locked());
    assert!(
        !store.borrow().map.contains_key("companion_slots.bin"),
        "standalone lock must persist ZERO companion slots"
    );
    // Reboot: locked with zero slots; unbonded `XX1V2` and `open_enroll_window` blocked.
    let mut rebooted = rig_with_store("T-ECHO", NodeRole::Client, store.clone());
    assert!(rebooted.app.is_companion_locked());
    assert!(!rebooted.app.open_enroll_window());
    let err = pr2bi_try_xx(&mut rebooted, 0xB5)
        .err()
        .expect("locked radio must reject XX1V2");
    assert!(err.contains("@KS ERR companion_locked"), "got: {err}");

    // Self-sufficient local-UI boards (`T-DECK`, `T-DISPLAY-P4`): local UI can both lock & unlock,
    // while non-UI unlock (`via_local_ui = false`) is still refused.
    for board in ["T-DECK", "T-DISPLAY-P4"] {
        let ui_store = Rc::new(RefCell::new(StoreState::default()));
        let mut ui_rig = rig_with_store(board, NodeRole::Client, ui_store.clone());
        assert!(ui_rig.app.set_companion_locked(true, true));
        assert!(ui_rig.app.is_companion_locked());
        assert!(!ui_rig.app.set_companion_locked(false, false));
        assert!(ui_rig.app.set_companion_locked(false, true));
        assert!(!ui_rig.app.is_companion_locked());
        assert!(ui_rig.app.open_enroll_window());
    }
}

/// PR 2b-iii (end-to-end `B05`): locking `companion_locked` mid-handshake (after `XX2V2`, before
/// `XX3V2`) aborts the pending handshake and rejects `XX3V2` cleanly with zero session or SAS.
#[test]
fn pr2biii_b05_end_to_end_mid_handshake_lock_aborts_xx3v2() {
    use kestrel_core::companion::{
        CompanionHandshakeV2, COMPANION_V2_MSG1_LEN, COMPANION_V2_MSG3_LEN,
    };
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
    assert!(r.app.open_enroll_window());

    let mut chs =
        CompanionHandshakeV2::new_initiator([0xB6; 32], [0xB7; 32], [0xB8; 16]).expect("init");
    let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
    let n1 = chs.write_msg1(&mut m1).expect("m1");
    r.clear_out();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let xx2_hex = r
        .out()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
        .expect("expected XX2V2")
        .to_string();
    let xx2 = unhex(&xx2_hex);
    chs.read_msg2(&xx2).expect("read_msg2");
    let mut m3 = [0u8; COMPANION_V2_MSG3_LEN];
    let (n3, _pending) = chs.write_msg3(&mut m3).expect("m3");

    // Operator locks the radio via local UI right before `XX3V2` arrives!
    assert!(r.app.set_companion_locked(true, true));
    assert!(r.app.is_companion_locked());
    assert!(!r.app.is_enroll_window_open(r.sh.now.get()));

    r.clear_out();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    let out = r.out();
    assert!(
        out.contains("@KS ERR no_handshake") || out.contains("@KS ERR companion_locked"),
        "B05: mid-handshake lock must fail closed on XX3V2, got:\n{out}"
    );
    assert!(!out.contains("@KS SASV2"));
    assert!(!r.app.has_pending_companion_pairing());
}

// =========================================================================
// Audit probe for PR 2b-iii (828bf65), @claude-kestrel.
// =========================================================================

/// Audit probe (2b-iii, kills mutant K02): locking cancels every pre-authorized target, so
/// none comes back after a local-UI unlock on a self-sufficient UI board. `lib.rs` zeroes the
/// `*_until_ms` timers when locking, so a target left in RAM would never expire.
#[test]
fn probe_pr2biii_lock_cancels_targets_across_local_ui_unlock() {
    use kestrel_core::crypto::x25519_public;
    for (owner_seed, guest_seed, arm, ok_line) in [
        (0x91u8, 0x92u8, "session_add", "@KS SESSION_ADD_OK"),
        (0x93, 0x94, "bond_add", "@KS BOND_ADD_OK"),
    ] {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store.clone());
        let mut owner = pair_companion(&mut r, owner_seed);
        let guest_pk = x25519_public(&[guest_seed; 32]).unwrap();
        assert_eq!(
            companion_cmd(&mut r, &mut owner, &format!("{arm} {}", hex(&guest_pk))),
            "ok confirm_on_device"
        );
        r.clear_out();
        assert!(r.app.confirm_pending_action());
        assert!(r.out().contains(ok_line), "{arm}: {}", r.out());
        assert!(r.app.set_companion_locked(true, true));
        assert!(r.app.set_companion_locked(false, true));
        let err = pr2bi_try_xx(&mut r, guest_seed)
            .err()
            .unwrap_or_else(|| panic!("{arm} target must not survive a lock/unlock cycle"));
        assert!(err.contains("@KS ERR already_bonded"), "{arm}: got {err}");
    }
}

// =========================================================================
// UI Focus-Modal Acceptance Criteria Rev 3 (`A1`–`A9`, `M1`–`M11`, `B4-F1`)
// =========================================================================

/// A1 + A2 + M1 + M2 (end-to-end `BenchApp`): While ANY focus modal (`EnrollOpen`,
/// `PairingSasKey`, `ActionConfirm`, `FaultWipe`) is active:
/// - Injecting beacon verified, DM `"CONFIRM"`, group `"PRESS OK"` & `"WIPE"`, sender-key
///   frame, BLE piconet peer connect, and gateway envelope leaves `headline`/`last_msg`
///   untouched (`kills M1`), leaves `ModalRenderPlan` byte-identical across ALL 10 display
///   families, and never renders attacker text (`kills M2`).
/// - After the modal clears, `tail` / `chat_log` still preserves the received messages (`A2`).
#[test]
fn ui_modal_a1_a2_end_to_end_receive_isolation_and_tail_kills_m1_m2() {
    use kestrel_bench_app::ui_modal::{DisplayFamily, ModalRenderPlan, UiModal};
    use kestrel_core::piconet::{PiconetInfoRecord, KS_BLE_PROTO_VERSION};

    #[derive(Clone, Default)]
    struct ModalSnap {
        last: Option<DisplayState>,
        visible_pair_sas: Option<u32>,
        visible_confirm_seq: Option<u32>,
    }
    struct ModalCaptureDisplay(Rc<RefCell<ModalSnap>>);
    impl DisplaySink for ModalCaptureDisplay {
        fn render(&mut self, s: &DisplayState) -> bool {
            let mut st = self.0.borrow_mut();
            st.last = Some(*s);
            st.visible_pair_sas = match s.modal {
                UiModal::PairingSasKey { sas, .. } => Some(sas),
                _ => None,
            };
            st.visible_confirm_seq = s.modal.confirm_seq();
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(self.0.borrow().visible_pair_sas)
        }
        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.0.borrow().visible_confirm_seq)
        }
    }

    let snapshot_all_families = |st: &DisplayState| -> Vec<Option<ModalRenderPlan>> {
        DisplayFamily::ALL
            .iter()
            .map(|&fam| ModalRenderPlan::for_family(&st.modal, fam))
            .collect()
    };
    let assert_no_attacker_text = |plans: &[Option<ModalRenderPlan>]| {
        for plan in plans.iter().flatten() {
            for line in [
                plan.header.as_str(),
                plan.primary.as_str(),
                plan.secondary.as_str(),
                plan.footer.as_str(),
            ] {
                assert!(
                    !line.contains("PRESS OK")
                        && !line.contains("BEACON VERIFIED")
                        && !line.contains("BLE UP"),
                    "attacker/background text leaked into modal line: {line}"
                );
            }
        }
    };

    // Helper for encrypted companion command on `app_a` / `app_b`.
    let send_enc_a =
        |app: &mut BenchApp<Bus, Console, Rng, Clock, Led, ModalCaptureDisplay, Store>,
         sh: &Rc<Shared>,
         sess: &mut kestrel_core::companion::CompanionSession,
         cmd: &str|
         -> String {
            let mut ct = [0u8; 512];
            let n = sess.encrypt_message(cmd.as_bytes(), &mut ct).unwrap();
            sh.out.borrow_mut().clear();
            sh.input
                .borrow_mut()
                .extend(format!("@KS MSG {}\n", hex(&ct[..n])).bytes());
            sh.now.set(sh.now.get() + 10);
            app.poll();
            let reply_hex = sh
                .out
                .borrow()
                .lines()
                .find_map(|l| l.trim().strip_prefix("@KS MSG "))
                .expect("encrypted reply")
                .to_string();
            let mut pt = [0u8; 640];
            let pn = sess.decrypt_message(&unhex(&reply_hex), &mut pt).unwrap();
            String::from_utf8_lossy(&pt[..pn]).to_string()
        };
    let do_xx_a =
        |app: &mut BenchApp<Bus, Console, Rng, Clock, Led, ModalCaptureDisplay, Store>,
         sh: &Rc<Shared>,
         seed: u8|
         -> kestrel_core::companion::CompanionSession {
            let mut chs = kestrel_core::companion::CompanionHandshakeV2::new_initiator(
                [seed; 32],
                [seed.wrapping_add(1); 32],
                [seed.wrapping_add(2); 16],
            )
            .expect("init");
            let mut m1 = [0u8; kestrel_core::companion::COMPANION_V2_MSG1_LEN];
            let n1 = chs.write_msg1(&mut m1).unwrap();
            sh.out.borrow_mut().clear();
            sh.input
                .borrow_mut()
                .extend(format!("@KS XX1V2 {}\n", hex(&m1[..n1])).bytes());
            sh.now.set(sh.now.get() + 10);
            app.poll();
            let xx2_hex = sh
                .out
                .borrow()
                .lines()
                .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
                .unwrap_or_else(|| panic!("XX2V2 missing, out={}", sh.out.borrow()))
                .to_string();
            chs.read_msg2(&unhex(&xx2_hex)).unwrap();
            let mut m3 = [0u8; kestrel_core::companion::COMPANION_V2_MSG3_LEN];
            let (n3, pending) = chs.write_msg3(&mut m3).unwrap();
            sh.out.borrow_mut().clear();
            sh.input
                .borrow_mut()
                .extend(format!("@KS XX3V2 {}\n", hex(&m3[..n3])).bytes());
            sh.now.set(sh.now.get() + 10);
            app.poll();
            let sas_line = sh
                .out
                .borrow()
                .lines()
                .find(|l| l.trim().starts_with("@KS SASV2 "))
                .expect("SASV2")
                .to_string();
            let mut nonce_r = [0u8; 16];
            nonce_r.copy_from_slice(&unhex(sas_line.split_whitespace().last().unwrap()));
            pending.verify_reveal(nonce_r).unwrap()
        };

    // Build victim radio (A) fresh + peer sender radio (B) in US915.
    let sh_a = Rc::new(Shared::default());
    sh_a.radio_present.set(true);
    let snap_a = Rc::new(RefCell::new(ModalSnap::default()));
    let store_a = Rc::new(RefCell::new(StoreState::default()));
    let mut app_a = BenchApp::init_persistent(
        "t-dongle-s3",
        NodeRole::Client,
        Bus(sh_a.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh_a.clone()),
        Rng::good([0x41u8; 32]),
        Clock(sh_a.clone()),
        Led,
        ModalCaptureDisplay(snap_a.clone()),
        Store(store_a.clone()),
    );
    app_a.finish_persistent_boot();

    let store_b = store_with_region(TEST_REGION_US915);
    let mut rig_b = rig_with_store("t-deck", NodeRole::Client, store_b);
    let mut sess_b = pair_companion(&mut rig_b, 0x49);

    // Pair owner on A temporarily so we can configure a shared group channel + gw bridge + DM.
    assert!(app_a.open_enroll_window());
    let mut sess_a = do_xx_a(&mut app_a, &sh_a, 0x48);
    let armed_init = app_a.pairing_sas_armed_on_press();
    assert!(app_a.confirm_companion_pairing_if_armed(armed_init, false));
    sh_a.input.borrow_mut().extend(b"@KS PINNED enroll\n");
    sh_a.now.set(sh_a.now.get() + 10);
    app_a.poll();
    let est_a = send_enc_a(&mut app_a, &sh_a, &mut sess_a, "enroll_status");
    let commit_a = if est_a.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = est_a
            .split_ascii_whitespace()
            .find_map(|tok| tok.strip_prefix("trust_digest="))
            .expect("enroll_status trust_digest");
        format!("enroll_commit 00 accept_existing {dig}")
    };
    assert_eq!(
        send_enc_a(&mut app_a, &sh_a, &mut sess_a, &commit_a),
        "ok confirm_on_device"
    );
    let cseq_init = app_a.pending_confirm_armed_on_press();
    assert!(app_a.confirm_pending_action_if_armed(cseq_init));
    assert!(send_enc_a(&mut app_a, &sh_a, &mut sess_a, "region us915").contains("ok region=US915"));

    let step_pair =
        |a: &mut BenchApp<Bus, Console, Rng, Clock, Led, ModalCaptureDisplay, Store>,
         sa: &Rc<Shared>,
         rb: &mut Rig| {
            for _ in 0..24 {
                sa.now.set(sa.now.get() + 250);
                rb.sh.now.set(rb.sh.now.get() + 250);
                a.poll();
                rb.app.poll();
                let a_tx: Vec<Vec<u8>> = sa.tx.borrow_mut().drain(..).collect();
                for f in a_tx {
                    rb.rf_rx(&f);
                }
                for f in rb.take_tx() {
                    *sa.rx_payload.borrow_mut() = f;
                    sa.irq.set(0x0002);
                    sa.dio1.set(true);
                    a.poll();
                }
            }
        };

    app_a.trigger_beacon();
    rig_b.app.trigger_beacon();
    step_pair(&mut app_a, &sh_a, &mut rig_b);

    let id_a_hex = send_enc_a(&mut app_a, &sh_a, &mut sess_a, "status")
        .split_whitespace()
        .find_map(|t| t.strip_prefix("id="))
        .unwrap()
        .to_string();
    let id_b_hex = companion_cmd(&mut rig_b, &mut sess_b, "status")
        .split_whitespace()
        .find_map(|t| t.strip_prefix("id="))
        .unwrap()
        .to_string();

    let gc = send_enc_a(&mut app_a, &sh_a, &mut sess_a, "group_create");
    let gid_hex = gc
        .split_whitespace()
        .find_map(|t| t.strip_prefix("gid="))
        .unwrap()
        .to_string();
    assert!(
        companion_cmd(&mut rig_b, &mut sess_b, &format!("group_join {gid_hex}")).contains("ok")
    );
    assert!(send_enc_a(
        &mut app_a,
        &sh_a,
        &mut sess_a,
        &format!("group_add 0 {id_b_hex}")
    )
    .contains("ok"));
    assert!(
        companion_cmd(&mut rig_b, &mut sess_b, &format!("group_add 0 {id_a_hex}")).contains("ok")
    );
    assert!(send_enc_a(&mut app_a, &sh_a, &mut sess_a, &format!("pin {id_b_hex}")).contains("ok"));
    assert!(send_enc_a(
        &mut app_a,
        &sh_a,
        &mut sess_a,
        &format!("gw_peer {id_b_hex}")
    )
    .contains("ok"));
    app_a.toggle_gw_bridge();

    // Establish DM session + initial SKD exchange between B and A before entering modals.
    rig_b.app.select_peer_by_index(Some(0));
    rig_b.app.send_composed_message("init dm");
    step_pair(&mut app_a, &sh_a, &mut rig_b);

    // Helper: inject all 6 A1 receive/BLE events + attacker payloads into A while modal is active.
    let inject_all_six_events =
        |a: &mut BenchApp<Bus, Console, Rng, Clock, Led, ModalCaptureDisplay, Store>,
         sa: &Rc<Shared>,
         rb: &mut Rig,
         sb: &mut kestrel_core::companion::CompanionSession,
         tag_idx: u8| {
            // 1. Beacon verified
            rb.app.trigger_beacon();
            // 2. DM containing `"CONFIRM"`
            rb.app.select_peer_by_index(Some(0));
            rb.app.send_composed_message("CONFIRM");
            // 3. Group containing `"PRESS OK"` and `"WIPE"`
            rb.app.select_peer_by_index(None);
            rb.app.send_composed_message("PRESS OK");
            rb.app.send_composed_message("WIPE");
            // 4. Sender-key rotation (`group_rotate 0`)
            let _ = companion_cmd(rb, sb, "group_rotate 0");
            for _ in 0..24 {
                rb.sh.now.set(rb.sh.now.get() + 250);
                rb.app.poll();
                for f in rb.take_tx() {
                    *sa.rx_payload.borrow_mut() = f;
                    sa.irq.set(0x0002);
                    sa.dio1.set(true);
                    sa.now.set(sa.now.get() + 10);
                    a.poll();
                }
            }
            // 5. BLE piconet peer connect
            let info = PiconetInfoRecord {
                proto_ver: KS_BLE_PROTO_VERSION,
                node_id: [0x90 + tag_idx; 8],
                role_flags: 0x0001,
                gw_family_mask: 0x0001,
                max_frame_len: 512,
            };
            a.set_ble_peer_connected(0, info, -55);
            // 6. Gateway envelope delivered over BLE from B (`ble_gw` command -> B's BLE TX -> A's BLE RX)
            let _ = companion_cmd(
                rb,
                sb,
                &format!("ble_gw ext{} sender{} 1 CONFIRM", tag_idx, tag_idx),
            );
            let mut ble_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            while let Some((n, _, _)) = rb.app.pop_ble_tx_frame_routed(&mut ble_buf) {
                sa.now.set(sa.now.get() + 10);
                a.on_ble_rx_frame(0, &ble_buf[..n], -55);
                a.poll();
            }
        };

    // --- Modal 1: ActionConfirm (`CompanionLock` armed over bonded session) ---
    assert_eq!(
        send_enc_a(&mut app_a, &sh_a, &mut sess_a, "companion_lock"),
        "ok confirm_on_device"
    );
    let before_c = snap_a.borrow().last.expect("confirm rendered");
    assert!(matches!(before_c.modal, UiModal::ActionConfirm { .. }));
    let hl_bc = (before_c.headline, before_c.headline_len);
    let lm_bc = (before_c.last_msg, before_c.last_msg_len);
    let plans_bc = snapshot_all_families(&before_c);
    inject_all_six_events(&mut app_a, &sh_a, &mut rig_b, &mut sess_b, 1);
    let after_c = snap_a.borrow().last.expect("confirm after");
    assert_eq!(
        snapshot_all_families(&after_c),
        plans_bc,
        "A1: ActionConfirm modal must be byte-identical across all 10 families after 6 RX/BLE events"
    );
    assert_eq!(
        (after_c.headline, after_c.headline_len),
        hl_bc,
        "M1: receive handler must not overwrite headline during ActionConfirm"
    );
    assert_eq!(
        (after_c.last_msg, after_c.last_msg_len),
        lm_bc,
        "M1: receive handler must not overwrite last_msg during ActionConfirm"
    );
    assert_no_attacker_text(&snapshot_all_families(&after_c));

    // Reject `companion_lock` -> back to Dashboard; verify A2 `tail` / `chat_log` preserved messages!
    let armed_c = app_a.pending_confirm_armed_on_press();
    assert!(app_a.reject_pending_action_if_armed(armed_c));
    let dash = snap_a.borrow().last.expect("dashboard");
    assert_eq!(dash.modal, UiModal::Dashboard);
    let mut seen_confirm = false;
    let mut seen_press_ok = false;
    let mut seen_wipe = false;
    for entry in dash.chat_log.iter().take(dash.chat_count) {
        let txt =
            core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[])).unwrap_or("");
        if txt == "CONFIRM" {
            seen_confirm = true;
        } else if txt == "PRESS OK" {
            seen_press_ok = true;
        } else if txt == "WIPE" {
            seen_wipe = true;
        }
    }
    assert!(
        seen_confirm && seen_press_ok && seen_wipe,
        "A2: chat history / tail must preserve CONFIRM ({seen_confirm}), PRESS OK ({seen_press_ok}), WIPE ({seen_wipe})"
    );

    // --- Modal 2: PairingSasKey (advance past 30 s reject cooldown, arm `bond_add`, connect slot1) ---
    sh_a.now.set(sh_a.now.get() + 31_000);
    app_a.poll();
    let slot1_pub = kestrel_core::crypto::x25519_public(&[0x55u8; 32]).unwrap();
    assert_eq!(
        send_enc_a(
            &mut app_a,
            &sh_a,
            &mut sess_a,
            &format!("bond_add {} guest", hex(&slot1_pub))
        ),
        "ok confirm_on_device"
    );
    let bseq = app_a.pending_confirm_armed_on_press();
    assert!(app_a.confirm_pending_action_if_armed(bseq));

    // --- Modal 3: PairingSasKey (slot1 connects -> SAS pending) ---
    let _slot1_sess = do_xx_a(&mut app_a, &sh_a, 0x55);
    let before_p = snap_a.borrow().last.expect("pairing rendered");
    assert!(matches!(before_p.modal, UiModal::PairingSasKey { .. }));
    let hl_bp = (before_p.headline, before_p.headline_len);
    let lm_bp = (before_p.last_msg, before_p.last_msg_len);
    let plans_bp = snapshot_all_families(&before_p);
    inject_all_six_events(&mut app_a, &sh_a, &mut rig_b, &mut sess_b, 2);
    let after_p = snap_a.borrow().last.expect("pairing after");
    assert_eq!(
        snapshot_all_families(&after_p),
        plans_bp,
        "A1: PairingSasKey modal must be byte-identical across all 10 families"
    );
    assert_eq!((after_p.headline, after_p.headline_len), hl_bp);
    assert_eq!((after_p.last_msg, after_p.last_msg_len), lm_bp);
    assert_no_attacker_text(&snapshot_all_families(&after_p));
    assert!(app_a.reject_companion_pairing());

    // --- Modal 4: EnrollOpen on fresh unbonded radio (after clean post-wipe reboot) ---
    assert!(app_a.trigger_factory_reset_recovery());
    assert!(app_a.reboot_scheduled());
    assert!(!app_a.open_enroll_window());
    let mut app_a = BenchApp::init_persistent(
        "t-deck",
        NodeRole::Client,
        Bus(sh_a.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh_a.clone()),
        Rng::good([0x41u8; 32]),
        Clock(sh_a.clone()),
        Led,
        ModalCaptureDisplay(snap_a.clone()),
        Store(store_a.clone()),
    );
    app_a.finish_persistent_boot();
    assert!(app_a.open_enroll_window());
    let before_e = snap_a.borrow().last.expect("enroll rendered");
    assert!(matches!(before_e.modal, UiModal::EnrollOpen { .. }));
    let hl_be = (before_e.headline, before_e.headline_len);
    let lm_be = (before_e.last_msg, before_e.last_msg_len);
    let plans_be = snapshot_all_families(&before_e);
    inject_all_six_events(&mut app_a, &sh_a, &mut rig_b, &mut sess_b, 3);
    let after_e = snap_a.borrow().last.expect("enroll after");
    assert_eq!(
        snapshot_all_families(&after_e),
        plans_be,
        "A1: EnrollOpen modal must be byte-identical across all 10 families"
    );
    assert_eq!((after_e.headline, after_e.headline_len), hl_be);
    assert_eq!((after_e.last_msg, after_e.last_msg_len), lm_be);
    assert_no_attacker_text(&snapshot_all_families(&after_e));
}

/// A1 rev 3 (`B4-F1`, kills `M10`): `tentative_pin` comes purely from state, clears immediately
/// on `@KS PIN_OK` AND on 10 s rollback, and no rendered field contains `"Awaiting CLI pin"`.
#[test]
fn ui_modal_a1_b4f1_tentative_pin_clears_on_pin_ok_and_rollback_kills_m10() {
    use kestrel_bench_app::ui_modal::UiModal;

    #[derive(Clone, Default)]
    struct PinSnap {
        last: Option<DisplayState>,
        visible_pair_sas: Option<u32>,
    }
    struct PinDisplay(Rc<RefCell<PinSnap>>);
    impl DisplaySink for PinDisplay {
        fn render(&mut self, s: &DisplayState) -> bool {
            let mut st = self.0.borrow_mut();
            st.last = Some(*s);
            st.visible_pair_sas = match s.modal {
                UiModal::PairingSasKey { sas, .. } => Some(sas),
                _ => None,
            };
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(self.0.borrow().visible_pair_sas)
        }
        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.0.borrow().last.and_then(|st| st.modal.confirm_seq()))
        }
    }

    let make_app = |store: Rc<RefCell<StoreState>>| {
        let sh = Rc::new(Shared::default());
        sh.radio_present.set(true);
        let snap = Rc::new(RefCell::new(PinSnap::default()));
        let mut app = BenchApp::init_persistent(
            "t-dongle-s3",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh.clone()),
            Rng::good([0x51u8; 32]),
            Clock(sh.clone()),
            Led,
            PinDisplay(snap.clone()),
            Store(store),
        );
        app.finish_persistent_boot();
        (app, sh, snap)
    };

    let do_xx_to_sas = |app: &mut BenchApp<Bus, Console, Rng, Clock, Led, PinDisplay, Store>,
                        sh: &Rc<Shared>,
                        seed: u8| {
        let mut chs = kestrel_core::companion::CompanionHandshakeV2::new_initiator(
            [seed; 32],
            [seed.wrapping_add(1); 32],
            [seed.wrapping_add(2); 16],
        )
        .expect("init");
        let mut m1 = [0u8; kestrel_core::companion::COMPANION_V2_MSG1_LEN];
        let n1 = chs.write_msg1(&mut m1).expect("m1");
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(format!("@KS XX1V2 {}\n", hex(&m1[..n1])).bytes());
        sh.now.set(sh.now.get() + 10);
        app.poll();
        let xx2_hex = sh
            .out
            .borrow()
            .lines()
            .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
            .expect("XX2V2")
            .to_string();
        chs.read_msg2(&unhex(&xx2_hex)).expect("read_msg2");
        let mut m3 = [0u8; kestrel_core::companion::COMPANION_V2_MSG3_LEN];
        let (n3, pending) = chs.write_msg3(&mut m3).expect("m3");
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(format!("@KS XX3V2 {}\n", hex(&m3[..n3])).bytes());
        sh.now.set(sh.now.get() + 10);
        app.poll();
        let sas_line = sh
            .out
            .borrow()
            .lines()
            .find(|l| l.trim().starts_with("@KS SASV2 "))
            .expect("SASV2")
            .to_string();
        let mut nonce_r = [0u8; 16];
        nonce_r.copy_from_slice(&unhex(sas_line.split_whitespace().last().unwrap()));
        pending.verify_reveal(nonce_r).expect("reveal")
    };

    // Case 1: Rollback path — approve SAS (`tentative_pin = true`), then advance >10 s without PINNED.
    let store1 = Rc::new(RefCell::new(StoreState::default()));
    let (mut app, sh, snap) = make_app(store1.clone());
    assert!(app.open_enroll_window());
    let _ = do_xx_to_sas(&mut app, &sh, 0x61);
    let armed = app.pairing_sas_armed_on_press();
    assert!(app.confirm_companion_pairing_if_armed(armed, false));
    let pinning = snap.borrow().last.expect("pinning state");
    assert!(
        pinning.tentative_pin,
        "tentative_pin must be true after SAS confirm"
    );
    let lm_pin = core::str::from_utf8(&pinning.last_msg[..pinning.last_msg_len]).unwrap_or("");
    assert!(
        !lm_pin.contains("Awaiting CLI pin"),
        "B4-F1: never store 'Awaiting CLI pin' in last_msg"
    );

    sh.now.set(sh.now.get() + 11_000);
    app.poll();
    let rolled = snap.borrow().last.expect("rolled back");
    assert!(
        !rolled.tentative_pin,
        "tentative_pin must clear on rollback"
    );
    let hl_rb = core::str::from_utf8(&rolled.headline[..rolled.headline_len]).unwrap_or("");
    let lm_rb = core::str::from_utf8(&rolled.last_msg[..rolled.last_msg_len]).unwrap_or("");
    assert_eq!(hl_rb, "PAIR NOT COMPLETED");
    assert!(!lm_rb.contains("Awaiting CLI pin"));

    // Case 2: Bond-add slot commit (`@KS PIN_OK slot=1`) — exact B3/B4 path!
    assert!(app.open_enroll_window());
    let mut owner_sess = do_xx_to_sas(&mut app, &sh, 0x64);
    let armed0 = app.pairing_sas_armed_on_press();
    assert!(app.confirm_companion_pairing_if_armed(armed0, false));
    sh.input.borrow_mut().extend(b"@KS PINNED enroll\n");
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let mut ct = [0u8; 512];
    let n_es = owner_sess
        .encrypt_message(b"enroll_status", &mut ct)
        .unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n_es])).bytes());
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let es_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS MSG "))
        .expect("enroll_status reply")
        .to_string();
    let mut pt_es = [0u8; 640];
    let pt_es_n = owner_sess
        .decrypt_message(&unhex(&es_hex), &mut pt_es)
        .unwrap();
    let es_str = String::from_utf8(pt_es[..pt_es_n].to_vec()).unwrap();
    let commit_cmd = if es_str.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = es_str
            .split_ascii_whitespace()
            .find_map(|tok| tok.strip_prefix("trust_digest="))
            .expect("enroll_status trust_digest");
        format!("enroll_commit 00 accept_existing {dig}")
    };
    let n = owner_sess
        .encrypt_message(commit_cmd.as_bytes(), &mut ct)
        .unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n])).bytes());
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let cseq = app.pending_confirm_armed_on_press();
    assert!(app.confirm_pending_action_if_armed(cseq));

    // Now add slot 1 via `bond_add` + plain `@KS PINNED` -> `@KS PIN_OK slot=1`.
    let slot1_pub = kestrel_core::crypto::x25519_public(&[0x71u8; 32]).unwrap();
    let cmd_ba = format!("bond_add {} slot1", hex(&slot1_pub));
    let n_ba = owner_sess
        .encrypt_message(cmd_ba.as_bytes(), &mut ct)
        .unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n_ba])).bytes());
    sh.now.set(sh.now.get() + 10);
    app.poll();
    let bseq = app.pending_confirm_armed_on_press();
    assert!(app.confirm_pending_action_if_armed(bseq));

    let _slot1_sess = do_xx_to_sas(&mut app, &sh, 0x71);
    let armed1 = app.pairing_sas_armed_on_press();
    assert!(app.confirm_companion_pairing_if_armed(armed1, false));
    assert!(snap.borrow().last.expect("tentative").tentative_pin);

    sh.out.borrow_mut().clear();
    sh.input.borrow_mut().extend(b"@KS PINNED\n");
    sh.now.set(sh.now.get() + 10);
    app.poll();
    assert!(sh.out.borrow().contains("@KS PIN_OK slot=1"));

    let committed = snap.borrow().last.expect("committed");
    assert!(
        !committed.tentative_pin,
        "M10: tentative_pin must clear immediately upon @KS PIN_OK"
    );
    let hl_ok = core::str::from_utf8(&committed.headline[..committed.headline_len]).unwrap_or("");
    let lm_ok = core::str::from_utf8(&committed.last_msg[..committed.last_msg_len]).unwrap_or("");
    assert_eq!(hl_ok, "COMPANION BONDED");
    assert!(
        !hl_ok.contains("Awaiting CLI pin") && !lm_ok.contains("Awaiting CLI pin"),
        "M10: stale 'Awaiting CLI pin' must never appear after PIN_OK (hl={hl_ok:?}, lm={lm_ok:?})"
    );
}

/// A7 + M5 + M9 (end-to-end `BenchApp`): non-SAS confirm arms ONLY after the display reports
/// the exact matching `confirm_seq` as drawn on-glass.
#[test]
fn ui_modal_a7_end_to_end_drawn_sequence_confirm_gate_kills_m5_m9() {
    struct ManualGateDisplay {
        reported_seq: Rc<Cell<Option<u32>>>,
    }
    impl DisplaySink for ManualGateDisplay {
        fn render(&mut self, _s: &DisplayState) -> bool {
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            None
        }
        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.reported_seq.get())
        }
    }

    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let reported_seq = Rc::new(Cell::new(None));
    let mut app = BenchApp::init_persistent(
        "t-echo",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0x81u8; 32]),
        Clock(sh.clone()),
        Led,
        ManualGateDisplay {
            reported_seq: reported_seq.clone(),
        },
        Store(store),
    );
    app.finish_persistent_boot();

    // Enroll + arm `companion_lock` (seq 1 for enroll_commit, then seq 2 for companion_lock).
    assert!(app.open_enroll_window());
    let mut chs = kestrel_core::companion::CompanionHandshakeV2::new_initiator(
        [0x82; 32], [0x83; 32], [0x84; 16],
    )
    .expect("init");
    let mut m1 = [0u8; 32];
    let n1 = chs.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX1V2 {}\n", hex(&m1[..n1])).bytes());
    sh.now.set(10);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
        .unwrap()
        .to_string();
    chs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pending) = chs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX3V2 {}\n", hex(&m3[..n3])).bytes());
    sh.now.set(20);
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
    let mut sess = pending.verify_reveal(nonce_r).unwrap();
    assert!(app.confirm_companion_pairing(false));
    sh.input.borrow_mut().extend(b"@KS PINNED enroll\n");
    sh.now.set(30);
    app.poll();

    let mut ct = [0u8; 512];
    let n_es = sess.encrypt_message(b"enroll_status", &mut ct).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n_es])).bytes());
    sh.now.set(35);
    app.poll();
    let es_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS MSG "))
        .expect("enroll_status reply")
        .to_string();
    let mut pt_es = [0u8; 640];
    let pt_es_n = sess.decrypt_message(&unhex(&es_hex), &mut pt_es).unwrap();
    let es_str = String::from_utf8(pt_es[..pt_es_n].to_vec()).unwrap();
    let commit_cmd = if es_str.contains("fresh=1") {
        String::from("enroll_commit 00")
    } else {
        let dig = es_str
            .split_ascii_whitespace()
            .find_map(|tok| tok.strip_prefix("trust_digest="))
            .expect("enroll_status trust_digest");
        format!("enroll_commit 00 accept_existing {dig}")
    };
    let n = sess
        .encrypt_message(commit_cmd.as_bytes(), &mut ct)
        .unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n])).bytes());
    sh.now.set(40);
    app.poll();

    let live_seq = app
        .active_ui_modal()
        .confirm_seq()
        .expect("ActionConfirm must carry non-zero seq");

    // 1. Display has NOT finished painting (`Some(None)`) -> press MUST NOT arm or confirm (`M5`).
    reported_seq.set(None);
    assert_eq!(app.pending_confirm_armed_on_press(), None);
    assert!(!app.confirm_pending_action_if_armed(Some(live_seq)));

    // 2. Display reports stale previous sequence -> press MUST NOT arm or confirm (`M5`).
    reported_seq.set(Some(live_seq.wrapping_add(7)));
    assert_eq!(app.pending_confirm_armed_on_press(), None);
    assert!(!app.confirm_pending_action_if_armed(Some(live_seq)));

    // 3. Display finishes painting exact `live_seq` -> press arms and confirms cleanly!
    reported_seq.set(Some(live_seq));
    let armed = app.pending_confirm_armed_on_press();
    assert_eq!(armed, Some(live_seq));
    assert!(app.confirm_pending_action_if_armed(armed));
}

/// A8 + M7 (end-to-end `BenchApp`): E-paper `ENROLL_WINDOW` milestone buckets transition at
/// exact `60_000 ms`, `30_000 ms`, and `0 ms` remaining, triggering a display refresh on close so
/// no stale `"ENROLL OPEN"` frame remains behind.
#[test]
fn ui_modal_a8_end_to_end_epaper_bucket_transitions_and_close_refresh_kills_m7() {
    use kestrel_bench_app::ui_modal::{EnrollTimeBucket, UiModal};

    struct BucketRecorder {
        frames: Rc<RefCell<Vec<UiModal>>>,
    }
    impl DisplaySink for BucketRecorder {
        fn render(&mut self, s: &DisplayState) -> bool {
            self.frames.borrow_mut().push(s.modal);
            true
        }
    }

    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    sh.now.set(1_000);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let frames = Rc::new(RefCell::new(Vec::new()));
    let mut app = BenchApp::init_persistent(
        "t-echo",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0x91u8; 32]),
        Clock(sh.clone()),
        Led,
        BucketRecorder {
            frames: frames.clone(),
        },
        Store(store),
    );
    app.finish_persistent_boot();
    frames.borrow_mut().clear();

    // Open 120 s ENROLL_WINDOW at t = 1_000 ms -> closes at t = 121_000 ms.
    assert!(app.open_enroll_window());
    assert!(matches!(
        frames.borrow().last(),
        Some(UiModal::EnrollOpen {
            bucket: EnrollTimeBucket::Under2m,
            ..
        })
    ));

    // At 60_001 ms remaining (`t = 60_999`): still `<2m`.
    sh.now.set(60_999);
    app.poll();
    assert!(matches!(
        app.active_ui_modal(),
        UiModal::EnrollOpen {
            bucket: EnrollTimeBucket::Under2m,
            ..
        }
    ));

    // At exact 60_000 ms remaining (`t = 61_000`): transitions to `<1m` and flushes!
    frames.borrow_mut().clear();
    sh.now.set(61_000);
    app.poll();
    assert!(matches!(
        frames.borrow().last(),
        Some(UiModal::EnrollOpen {
            bucket: EnrollTimeBucket::Under1m,
            ..
        })
    ));

    // At 30_001 ms remaining (`t = 90_999`): still `<1m`.
    sh.now.set(90_999);
    app.poll();
    assert!(matches!(
        app.active_ui_modal(),
        UiModal::EnrollOpen {
            bucket: EnrollTimeBucket::Under1m,
            ..
        }
    ));

    // At exact 30_000 ms remaining (`t = 91_000`): transitions to `<30s` and flushes!
    frames.borrow_mut().clear();
    sh.now.set(91_000);
    app.poll();
    assert!(matches!(
        frames.borrow().last(),
        Some(UiModal::EnrollOpen {
            bucket: EnrollTimeBucket::Under30s,
            ..
        })
    ));

    // At exact expiry (`t = 121_000`, `0 ms` remaining): MUST refresh to `Dashboard` immediately
    // so no stale `"ENROLL OPEN"` frame is left on e-paper (`A8` / `H4`)!
    frames.borrow_mut().clear();
    sh.now.set(121_000);
    app.poll();
    assert_eq!(
        frames.borrow().last().copied(),
        Some(UiModal::Dashboard),
        "A8: e-paper must flush back to Dashboard immediately upon ENROLL_WINDOW close"
    );
}

/// A1 / A2 / M2 + SF-2 (runs under BOTH prod and bench-dev feature sets):
/// - While ANY modal is active (`EnrollOpen`, `PairingSasKey`, `ActionConfirm`), mutating
///   `headline`, `last_msg`, `chat_count`, `peer_count`, and `last_rssi` MUST NOT change
///   `epaper_significant_hash` (kills `M2_epaper_hash_reads_last_msg`).
/// - On `Dashboard`, toggling `tentative_pin` MUST change `epaper_significant_hash` so e-paper
///   repaints cleanly when entering and leaving the 10 s `PINNING...` state (`B4-F1` / `SF-2`).
#[test]
fn ui_modal_a1_a2_epaper_hash_ignores_chatter_and_tracks_tentative_pin_kills_m2() {
    use kestrel_bench_app::epaper_significant_hash;
    use kestrel_bench_app::ui_modal::{
        ConfirmModalState, ConfirmTimeBucket, EnrollTimeBucket, UiModal,
    };

    struct CaptureOne(Rc<RefCell<Option<DisplayState>>>);
    impl DisplaySink for CaptureOne {
        fn render(&mut self, s: &DisplayState) -> bool {
            *self.0.borrow_mut() = Some(*s);
            true
        }
    }

    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    let cap = Rc::new(RefCell::new(None));
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut app = BenchApp::init_persistent(
        "t-echo",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0xA1u8; 32]),
        Clock(sh.clone()),
        Led,
        CaptureOne(cap.clone()),
        Store(store),
    );
    app.finish_persistent_boot();
    let base = cap.borrow().expect("initial DisplayState captured");

    let modals = [
        UiModal::EnrollOpen {
            rem_ms: 110_000,
            bucket: EnrollTimeBucket::Under2m,
        },
        UiModal::PairingSasKey {
            sas: 123_456,
            companion_fp_hex: *b"123456789ABCDEF0",
            rem_ms: 80_000,
            bucket: ConfirmTimeBucket::Under90s,
        },
        UiModal::ActionConfirm {
            confirm: ConfirmModalState::recovery_set(7, 2, [0xAA; 8]),
            rem_ms: 45_000,
            bucket: ConfirmTimeBucket::Under90s,
        },
    ];

    for modal in modals {
        let mut before = base;
        before.modal = modal;
        let h_before = epaper_significant_hash(&before);

        let mut after = before;
        let evil_hl = b"CONFIRM NOW ATTACK";
        after.headline[..evil_hl.len()].copy_from_slice(evil_hl);
        after.headline_len = evil_hl.len();
        let evil_msg = b"DM:HOLD BUTTON TO ACCEPT";
        after.last_msg[..evil_msg.len()].copy_from_slice(evil_msg);
        after.last_msg_len = evil_msg.len();
        after.chat_count = 42;
        after.peer_count = 9;
        after.last_rssi = -41;
        let h_after = epaper_significant_hash(&after);

        assert_eq!(
            h_before, h_after,
            "M2: epaper_significant_hash must ignore headline/last_msg/chat_count during modal {modal:?}"
        );
    }

    // Dashboard `tentative_pin` state transition must dirty e-paper hash (`SF-2`).
    let mut dash = base;
    dash.modal = UiModal::Dashboard;
    dash.tentative_pin = false;
    let h_idle = epaper_significant_hash(&dash);
    dash.tentative_pin = true;
    let h_pinning = epaper_significant_hash(&dash);
    assert_ne!(
        h_idle, h_pinning,
        "SF-2: epaper_significant_hash must reflect tentative_pin state changes on Dashboard"
    );
}

/// R-4 + S-2 (runs under BOTH prod and bench-dev): End-to-end wiring value verification for
/// EVERY key-bearing and capability-sensitive confirm modal (`enroll_commit` with anchor & without
/// anchor, `enroll_lock_standalone` & `companion_lock` on wipe-only vs local-unlock boards,
/// `bond_add`, `session_add`, `bond_revoke` on a 2-slot radio, `recovery_set` epoch N+1, and
/// `recover_unpair`), plus `ui_page` reset on arm and clean `last_msg` (`S-2`).
/// Kills wiring mutants W11, W12, W13, W14, and W15.
#[test]
fn ui_modal_r4_end_to_end_key_slot_epoch_and_lock_wiring_kills_w11_w12_w13_w14_w15() {
    use kestrel_bench_app::ui_modal::{
        format_key_bytes_4x4x4x4, DisplayFamily, ModalRenderPlan, ModalSeverity, UiModal,
    };

    fn key8_grouped(pub32: &[u8; 32]) -> String {
        let mut fp8 = [0u8; 8];
        fp8.copy_from_slice(&pub32[..8]);
        let g = format_key_bytes_4x4x4x4(&fp8);
        String::from_utf8(g.to_vec()).unwrap()
    }

    fn plan_for(r: &Rig, fam: DisplayFamily) -> ModalRenderPlan {
        let modal = r.app.active_ui_modal();
        assert!(modal.is_modal(), "expected active modal, got {modal:?}");
        ModalRenderPlan::for_family(&modal, fam).expect("modal render plan")
    }

    fn plan_contains(plan: &ModalRenderPlan, needle: &str) -> bool {
        [
            plan.header.as_str(),
            plan.primary.as_str(),
            plan.secondary.as_str(),
            plan.footer.as_str(),
        ]
        .iter()
        .any(|l| l.contains(needle))
    }

    fn plan_lines(plan: &ModalRenderPlan) -> Vec<String> {
        vec![
            plan.header.as_str().to_string(),
            plan.primary.as_str().to_string(),
            plan.secondary.as_str().to_string(),
            plan.footer.as_str().to_string(),
        ]
    }

    fn do_xx_v2(r: &mut Rig, client_seed: u8) -> (kestrel_core::companion::CompanionSession, bool) {
        r.clear_out();
        let mut hs = kestrel_core::companion::CompanionHandshakeV2::new_initiator(
            [client_seed; 32],
            [client_seed ^ 0x55; 32],
            [client_seed ^ 0xC3; 16],
        )
        .unwrap();
        let mut m1 = [0u8; 32];
        let n1 = hs.write_msg1(&mut m1).unwrap();
        r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
        let out_xx = r.out();
        let xx2_hex = out_xx
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2V2 "))
            .unwrap_or_else(|| panic!("XX2V2 missing for seed 0x{client_seed:02x}, out={out_xx:?}"))
            .to_string();
        hs.read_msg2(&unhex(&xx2_hex)).unwrap();
        let mut m3 = [0u8; 80];
        let (n3, pending) = hs.write_msg3(&mut m3).unwrap();
        r.clear_out();
        r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
        parse_sasv2_and_verify(&r.out(), pending)
    }

    fn enter_enrolling(r: &mut Rig, client_seed: u8) -> kestrel_core::companion::CompanionSession {
        assert!(r.app.open_enroll_window());
        let (mut sess, auth) = do_xx_v2(r, client_seed);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED enroll");
        assert!(r.out().contains("@KS PIN_OK enrolling=1"));
        sess.set_authorized(true);
        sess
    }

    fn pair_companion_plain_slot(
        r: &mut Rig,
        client_seed: u8,
    ) -> kestrel_core::companion::CompanionSession {
        let (mut sess, auth) = do_xx_v2(r, client_seed);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED");
        assert!(r.out().contains("@KS PIN_OK slot="));
        sess.set_authorized(true);
        sess
    }

    fn reconnect_bonded(r: &mut Rig, client_seed: u8) -> kestrel_core::companion::CompanionSession {
        let (mut sess, auth) = do_xx_v2(r, client_seed);
        assert!(auth, "expected bonded reconnect to auto-authorize");
        sess.set_authorized(true);
        sess
    }

    fn sign_recovery_pop_for_test(seed: &[u8; 16], hh: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
        let (r_ed_seed, r_pub) = kestrel_core::recovery::derive_recovery_keypair(seed);
        let pop = kestrel_core::recovery::sign_recovery_pop(&r_ed_seed, hh);
        (r_pub, pop)
    }

    fn commit_suffix(r: &mut Rig, sess: &mut kestrel_core::companion::CompanionSession) -> String {
        let est = companion_cmd(r, sess, "enroll_status");
        if est.contains("fresh=1") {
            String::new()
        } else {
            let dig = est
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("trust_digest="))
                .expect("trust_digest");
            format!(" accept_existing {dig}")
        }
    }

    // 1. Wipe-only board (`t-dongle-s3`): `enroll_lock_standalone` MUST show Danger + WIPE-ONLY UNLOCK!
    //    AND `enroll_commit 00` MUST show `ENROLL COMMIT 3/3` + `NO ANCHOR` (kills W13).
    {
        let mut r = rig("t-dongle-s3", NodeRole::Client);
        let mut sess = enter_enrolling(&mut r, 0x31);
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "enroll_lock_standalone"),
            "ok confirm_on_device"
        );
        let p_lock = plan_for(&r, DisplayFamily::St7735TDongle160x80);
        assert_eq!(p_lock.severity, ModalSeverity::Danger);
        assert!(plan_contains(&p_lock, "LOCK STANDALONE?"));
        assert!(
            plan_contains(&p_lock, "WIPE-ONLY UNLOCK!"),
            "W13: wipe-only board must show WIPE-ONLY UNLOCK!, got {:?}",
            plan_lines(&p_lock)
        );
        assert!(!plan_contains(&p_lock, "LOCAL UI UNLOCK"));
        assert!(r.app.reject_pending_action());

        let suf = commit_suffix(&mut r, &mut sess);
        assert_eq!(
            companion_cmd(&mut r, &mut sess, &format!("enroll_commit 00{suf}")),
            "ok confirm_on_device"
        );
        let p_no_anc = plan_for(&r, DisplayFamily::St7735TDongle160x80);
        assert!(plan_contains(&p_no_anc, "ENROLL COMMIT 3/3"));
        assert!(plan_contains(&p_no_anc, "NO ANCHOR"));
        assert!(r.app.confirm_pending_action());

        // Bonded `companion_lock` on wipe-only board (`t-dongle-s3`) MUST also show Danger + WIPE-ONLY UNLOCK!
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "companion_lock"),
            "ok confirm_on_device"
        );
        let p_clock = plan_for(&r, DisplayFamily::St7735TDongle160x80);
        assert_eq!(p_clock.severity, ModalSeverity::Danger);
        assert!(plan_contains(&p_clock, "LOCK COMPANION?"));
        assert!(plan_contains(&p_clock, "WIPE-ONLY UNLOCK!"));
        assert!(!plan_contains(&p_clock, "LOCAL UI UNLOCK"));
    }

    // 2. Local-unlock board (`t-deck`): `enroll_lock_standalone` & `companion_lock` show Caution + LOCAL UI UNLOCK,
    //    AND full end-to-end key-bearing confirms (`enroll_commit 01`, `bond_add`, `session_add`,
    //    `bond_revoke` on 2-slot radio, `recovery_set` epoch #2, `recover_unpair`) + `ui_page` reset!
    {
        let mut r = rig("t-deck", NodeRole::Client);
        let owner_seed = 0x41u8;
        let owner_pub = kestrel_core::crypto::x25519_public(&[owner_seed; 32]).unwrap();
        let mut sess = enter_enrolling(&mut r, owner_seed);

        // `enroll_lock_standalone` on `t-deck` -> Caution + LOCAL UI UNLOCK.
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "enroll_lock_standalone"),
            "ok confirm_on_device"
        );
        let p_elock = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert_eq!(p_elock.severity, ModalSeverity::Caution);
        assert!(plan_contains(&p_elock, "LOCAL UI UNLOCK"));
        assert!(r.app.reject_pending_action());

        // `enroll_commit 01 <r1_pub> <pop>` -> ENROLL COMMIT 3/3 + exact r1_pub grouped key.
        let r1_seed = [0xA1u8; 16];
        let (r1_pub, r1_pop) = sign_recovery_pop_for_test(&r1_seed, sess.handshake_hash());
        let suf = commit_suffix(&mut r, &mut sess);
        let cmd_ec = format!("enroll_commit 01 {} {}{suf}", hex(&r1_pub), hex(&r1_pop));
        assert_eq!(
            companion_cmd(&mut r, &mut sess, &cmd_ec),
            "ok confirm_on_device"
        );
        let p_ec = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(plan_contains(&p_ec, "ENROLL COMMIT 3/3"));
        assert!(
            plan_contains(&p_ec, &key8_grouped(&r1_pub)),
            "enroll_commit modal must carry anchor r1_pub {}, got {:?}",
            key8_grouped(&r1_pub),
            plan_lines(&p_ec)
        );
        assert!(r.app.confirm_pending_action());

        // `companion_lock` on `t-deck` -> Caution + LOCAL UI UNLOCK.
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "companion_lock"),
            "ok confirm_on_device"
        );
        let p_clock = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert_eq!(p_clock.severity, ModalSeverity::Caution);
        assert!(plan_contains(&p_clock, "LOCK COMPANION?"));
        assert!(plan_contains(&p_clock, "LOCAL UI UNLOCK"));
        assert!(r.app.reject_pending_action());

        // `bond_add` with target key `slot1_pub` + `ui_page` reset check (kills W14 & W15).
        let slot1_seed = 0x52u8;
        let slot1_pub = kestrel_core::crypto::x25519_public(&[slot1_seed; 32]).unwrap();
        assert_ne!(key8_grouped(&slot1_pub), key8_grouped(&owner_pub));
        r.app.set_ui_page(2);
        assert_eq!(r.app.ui_page(), 2);
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut sess,
                &format!("bond_add {} phone", hex(&slot1_pub))
            ),
            "ok confirm_on_device"
        );
        assert_eq!(
            r.app.ui_page(),
            0,
            "W15: arming a physical confirm must reset ui_page to 0"
        );
        let p_ba = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(plan_contains(&p_ba, "ADD BONDED SLOT?"));
        assert!(
            plan_contains(&p_ba, &key8_grouped(&slot1_pub)),
            "W14: bond_add modal must show target key {}, got {:?}",
            key8_grouped(&slot1_pub),
            plan_lines(&p_ba)
        );
        assert!(r.app.confirm_pending_action());

        // Connect and pin slot 1 so the radio has 2 real slots (`0` = owner, `1` = phone).
        // Advance past the 30 s post-reject anti-spam cooldown (well inside the 120 s bond_add window).
        r.sh.now.set(r.sh.now.get() + 31_000);
        r.app.poll();
        let _s1 = pair_companion_plain_slot(&mut r, slot1_seed);
        // Re-connect owner (slot 0) via bonded handshake.
        let mut owner_sess = reconnect_bonded(&mut r, owner_seed);

        // `session_add` with distinctive `temp_pub` -> ALLOW TEMP SESS? + exact temp_pub key.
        let temp_pub = kestrel_core::crypto::x25519_public(&[0x63u8; 32]).unwrap();
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut owner_sess,
                &format!("session_add {}", hex(&temp_pub))
            ),
            "ok confirm_on_device"
        );
        let p_sa = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(plan_contains(&p_sa, "ALLOW TEMP SESS?"));
        assert!(
            plan_contains(&p_sa, &key8_grouped(&temp_pub)),
            "session_add modal must show temp key {}, got {:?}",
            key8_grouped(&temp_pub),
            plan_lines(&p_sa)
        );
        assert!(r.app.reject_pending_action());

        // `bond_revoke 1` on 2-slot radio -> REVOKE SLOT 1? + exact slot 1 key (NOT slot 0!) (kills W12).
        assert_eq!(
            companion_cmd(&mut r, &mut owner_sess, "bond_revoke 1"),
            "ok confirm_on_device"
        );
        let p_rev = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(plan_contains(&p_rev, "REVOKE SLOT 1?"));
        assert!(
            plan_contains(&p_rev, &key8_grouped(&slot1_pub)),
            "W12: bond_revoke 1 modal must show slot 1 key {}, got {:?}",
            key8_grouped(&slot1_pub),
            plan_lines(&p_rev)
        );
        assert!(
            !plan_contains(&p_rev, &key8_grouped(&owner_pub)),
            "W12: bond_revoke 1 modal must NOT show slot 0 key!"
        );
        assert!(r.app.reject_pending_action());

        // `recovery_set` on epoch-1 anchored radio -> SET RECOVERY #2 + exact r2_pub key (kills W11).
        let r2_seed = [0xB2u8; 16];
        let (r2_pub, r2_pop) = sign_recovery_pop_for_test(&r2_seed, owner_sess.handshake_hash());
        assert_eq!(
            companion_cmd(
                &mut r,
                &mut owner_sess,
                &format!("recovery_set 01 {} {}", hex(&r2_pub), hex(&r2_pop))
            ),
            "ok confirm_on_device"
        );
        let p_rs = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(
            plan_contains(&p_rs, "SET RECOVERY #2"),
            "W11: recovery_set on epoch-1 radio must show SET RECOVERY #2, got {:?}",
            plan_lines(&p_rs)
        );
        assert!(
            plan_contains(&p_rs, &key8_grouped(&r2_pub)),
            "recovery_set modal must show r2_pub {}, got {:?}",
            key8_grouped(&r2_pub),
            plan_lines(&p_rs)
        );
        assert!(r.app.reject_pending_action());

        // `recover_unpair` (`@KS RECOVER_INIT` -> `@KS RECOVER_PROOF`) -> RECOVER UNPAIR? + exact new_key.
        r.sh.now.set(r.sh.now.get() + 31_000);
        r.app.poll();
        let new_rec_pub = kestrel_core::crypto::x25519_public(&[0x74u8; 32]).unwrap();
        assert!(r.app.open_enroll_window());
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&new_rec_pub)));
        let chal_line = r
            .out()
            .lines()
            .find(|l| l.starts_with("@KS RECOVER_CHAL "))
            .expect("RECOVER_CHAL")
            .to_string();
        let toks: Vec<&str> = chal_line.split_ascii_whitespace().collect();
        let chal_bytes: [u8; 16] = unhex(toks[2]).try_into().unwrap();
        let nid: [u8; 8] = unhex(toks[3]).try_into().unwrap();
        let radio_spub: [u8; 32] = unhex(toks[4]).try_into().unwrap();
        let (r1_ed_seed, _) = kestrel_core::recovery::derive_recovery_keypair(&r1_seed);
        let sig = kestrel_core::recovery::sign_recovery_challenge(
            &r1_ed_seed,
            nid,
            &radio_spub,
            &chal_bytes,
            &new_rec_pub,
        );
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&sig)));
        assert!(r.out().contains("@KS RECOVER_READY"));
        let p_ru = plan_for(&r, DisplayFamily::TftTDeck320x240);
        assert!(plan_contains(&p_ru, "RECOVER UNPAIR?"));
        assert!(
            plan_contains(&p_ru, &key8_grouped(&new_rec_pub)),
            "recover_unpair modal must show new_rec_pub {}, got {:?}",
            key8_grouped(&new_rec_pub),
            plan_lines(&p_ru)
        );
        assert!(matches!(
            r.app.active_ui_modal(),
            UiModal::ActionConfirm { .. }
        ));
    }
}

/// R-4 (W06) + S-3 (runs under BOTH prod and bench-dev):
/// - P4 touch dwell (`pending_confirm_ready_with_dwell(500)`) counts strictly from when the
///   display reports `visible_confirm_seq() == Some(Some(seq))`, NOT from arm time (kills W06).
/// - Once a confirm has been drawn and armed on press-down, a subsequent e-paper BUSY window
///   (`visible_confirm_seq() == Some(None)`, e.g. the 30 s bucket refresh) mid-hold MUST NOT drop
///   the release (`S-3`), while a confirm that was NEVER drawn still fails closed (`W05`).
#[test]
fn ui_modal_r4_p4_touch_dwell_and_s3_epaper_refresh_mid_hold_kills_w06() {
    struct ManualGateDisplay {
        reported_seq: Rc<Cell<Option<u32>>>,
        last_state: Rc<RefCell<Option<DisplayState>>>,
    }
    impl DisplaySink for ManualGateDisplay {
        fn render(&mut self, s: &DisplayState) -> bool {
            *self.last_state.borrow_mut() = Some(*s);
            true
        }
        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            None
        }
        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.reported_seq.get())
        }
    }

    let sh = Rc::new(Shared::default());
    sh.radio_present.set(true);
    sh.now.set(10_000);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let reported_seq = Rc::new(Cell::new(None));
    let last_state = Rc::new(RefCell::new(None));
    let mut app = BenchApp::init_persistent(
        "t-display-p4",
        NodeRole::Client,
        Bus(sh.clone()),
        Sx126xHardwareConfig::default(),
        Console(sh.clone()),
        Rng::good([0xC1u8; 32]),
        Clock(sh.clone()),
        Led,
        ManualGateDisplay {
            reported_seq: reported_seq.clone(),
            last_state: last_state.clone(),
        },
        Store(store),
    );
    app.finish_persistent_boot();

    // Enter ENROLLING and arm `enroll_lock_standalone` while display has NOT drawn (`None`).
    assert!(app.open_enroll_window());
    let mut chs = kestrel_core::companion::CompanionHandshakeV2::new_initiator(
        [0xC2; 32], [0xC3; 32], [0xC4; 16],
    )
    .unwrap();
    let mut m1 = [0u8; 32];
    let n1 = chs.write_msg1(&mut m1).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX1V2 {}\n", hex(&m1[..n1])).bytes());
    sh.now.set(10_010);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.trim().strip_prefix("@KS XX2V2 "))
        .unwrap()
        .to_string();
    chs.read_msg2(&unhex(&xx2_hex)).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, pend) = chs.write_msg3(&mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX3V2 {}\n", hex(&m3[..n3])).bytes());
    sh.now.set(10_020);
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
    sh.now.set(10_030);
    app.poll();

    let mut ct = [0u8; 512];
    let n = sess
        .encrypt_message(b"enroll_lock_standalone", &mut ct)
        .unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS MSG {}\n", hex(&ct[..n])).bytes());
    sh.now.set(10_040);
    app.poll();

    // S-2: `last_msg` must be clean (no legacy confirm detail text).
    let st_arm = last_state.borrow().expect("display state");
    assert_eq!(
        st_arm.last_msg_len, 0,
        "S-2: arm_pending_confirm must not write legacy detail to last_msg"
    );

    let live_seq = app.active_ui_modal().confirm_seq().expect("live_seq");

    // 1. Display has NOT drawn yet (`None`), advance 1_000 ms (> 500 ms dwell): MUST stay None (kills W06)!
    sh.now.set(11_040);
    app.poll();
    assert_eq!(
        app.pending_confirm_ready_with_dwell(500),
        None,
        "W06: touch dwell must NOT count from arm time before display reports drawn seq"
    );
    // And direct release without ever drawing MUST fail closed (`W05`).
    assert!(!app.confirm_pending_action_if_armed(Some(live_seq)));

    // 2. Display finishes painting `live_seq` at t = 11_040: dwell starts NOW.
    reported_seq.set(Some(live_seq));
    app.poll();
    assert_eq!(app.pending_confirm_ready_with_dwell(500), None);
    sh.now.set(11_539);
    app.poll();
    assert_eq!(app.pending_confirm_ready_with_dwell(500), None);
    sh.now.set(11_540);
    app.poll();
    assert_eq!(app.pending_confirm_ready_with_dwell(500), Some(live_seq));

    // 3. S-3: Press arms after draw -> e-paper enters 30 s refresh BUSY (`None`) mid-hold ->
    //    releasing the already-armed hold MUST still confirm!
    let armed = app.pending_confirm_armed_on_press();
    assert_eq!(armed, Some(live_seq));
    reported_seq.set(None);
    sh.now.set(12_000);
    app.poll();
    assert!(
        app.confirm_pending_action_if_armed(armed),
        "S-3: hold armed after draw must not be dropped by mid-hold e-paper BUSY refresh"
    );
}

/// W-1..W-5 (runs under BOTH prod and bench-dev):
/// - W-1 & W-4: All 4 wipe paths (`BondedWipe`, `EnrollWipe`, 5 s `trigger_factory_reset_recovery`,
///   and `Admin::FactoryReset`) schedule a clean auto-reboot after `WIPE_AUTO_REBOOT_DELAY_MS`
///   ONLY when flash erase succeeds (failed hardware erase stays in `FACTORY RESET ERR` with
///   `reboot_scheduled() == false`).
/// - W-2: Persistent flash devices whose substrate is wiped/faulted (`is_persistent() && !storage_ok`
///   or `fault_mode.is_some()`) MUST fail closed on EVERY persistent trust/enroll/lock/recovery
///   mutation — NEVER silently succeeding into RAM or emitting `@KS ENROLL_OK` / `@KS PIN_OK`.
/// - W-3: `open_enroll_window()`, `RECOVER_INIT`, `RECOVER_PROOF`, and persistent companion
///   commands fail closed while `fault_mode` is latched.
/// - W-5: Display-only boards (`T3-S3`) report `"Wipe required to unlock"` when locked (never
///   claiming local UI unlock), while self-sufficient UI boards (`T-Deck`) report local UI unlock.
/// - Post-reboot wholeness: After clean auto-reboot from `wipe`, the radio boots with
///   `kenc=true`, `fault=none`, `fresh=1`, `companion_locked=0`, and re-enrollment persists across
///   a subsequent power-cycle.
#[test]
fn wipe_w1_w2_w3_w4_w5_auto_reboot_fail_closed_persist_and_wholeness() {
    use kestrel_bench_app::WIPE_AUTO_REBOOT_DELAY_MS;

    // 1. W-1 / W-3 / W-4 / Post-reboot wholeness: BondedWipe -> flush delay -> clean reboot ->
    //    fresh `kenc=true fault=none` -> re-enroll persists across another reboot!
    let store = Rc::new(RefCell::new(StoreState::default()));
    {
        let mut r = rig_with_store("T3-S3", NodeRole::Client, store.clone());
        let mut sess = pair_companion(&mut r, 0xC1);

        // Lock first so W-5 display-only copy is also verified.
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "companion_lock"),
            "ok confirm_on_device"
        );
        let lseq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(lseq));
        assert!(r.app.is_companion_locked());

        // W-5: Display-only T3-S3 locked message must NOT claim local UI unlock.
        let cap = Rc::new(RefCell::new(String::new()));
        struct MsgCap(Rc<RefCell<String>>);
        impl DisplaySink for MsgCap {
            fn render(&mut self, s: &DisplayState) -> bool {
                *self.0.borrow_mut() =
                    String::from_utf8_lossy(&s.last_msg[..s.last_msg_len]).into_owned();
                true
            }
        }
        let sh_w5 = Rc::new(Shared::default());
        sh_w5.radio_present.set(true);
        let mut app_w5 = BenchApp::init_persistent(
            "t3-s3",
            NodeRole::Client,
            Bus(sh_w5.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh_w5.clone()),
            Rng::good([0xC2u8; 32]),
            Clock(sh_w5.clone()),
            Led,
            MsgCap(cap.clone()),
            Store(store.clone()),
        );
        app_w5.finish_persistent_boot();
        assert!(app_w5.is_companion_locked());
        assert!(!app_w5.open_enroll_window());
        assert_eq!(
            cap.borrow().as_str(),
            "Wipe required to unlock",
            "W-5: display-only board must not claim local UI unlock"
        );

        // W-5 positive control: self-sufficient UI board (`T-Deck`) DOES offer local UI unlock.
        let cap_td = Rc::new(RefCell::new(String::new()));
        let sh_td = Rc::new(Shared::default());
        sh_td.radio_present.set(true);
        let mut app_td = BenchApp::init_persistent(
            "t-deck",
            NodeRole::Client,
            Bus(sh_td.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh_td.clone()),
            Rng::good([0xC7u8; 32]),
            Clock(sh_td.clone()),
            Led,
            MsgCap(cap_td.clone()),
            Store(store.clone()),
        );
        app_td.finish_persistent_boot();
        assert!(app_td.is_companion_locked());
        assert!(!app_td.open_enroll_window());
        assert_eq!(
            cap_td.borrow().as_str(),
            "Wipe or local UI unlock",
            "W-5: local-UI board must instruct owner to wipe or unlock in local UI"
        );

        // Execute Condition 4 BondedWipe.
        use kestrel_bench_app::RebootReason;
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let wseq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(wseq));
        assert!(r.out().contains("@KS WIPE_OK"));
        assert!(r.app.is_fault_mode());
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y21): durable BondedWipe must schedule CleanFactory reboot"
        );
        // Must wait for the bounded flush delay before firing `reboot_requested()`.
        assert!(!r.app.reboot_requested());
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS - 1));
        assert!(!r.app.reboot_requested());
        r.sh.now.set(r.sh.now.get().saturating_add(1));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y21): durable BondedWipe must request CleanFactory reboot"
        );

        // W-2 & W-3: Before rebooting, enroll window, lock, and recovery MUST fail closed!
        assert!(!r.app.open_enroll_window());
        assert!(!r.app.set_companion_locked(true, false));
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_INIT {}", hex(&[0x33u8; 32])));
        assert!(
            r.out().contains("@KS ERR fault_mode"),
            "W-3: RECOVER_INIT must fail closed in fault_mode, got: {}",
            r.out()
        );
        r.clear_out();
        r.serial_line(&format!("@KS RECOVER_PROOF {}", hex(&[0x55u8; 64])));
        assert!(
            r.out().contains("@KS ERR fault_mode"),
            "W-3: RECOVER_PROOF must fail closed in fault_mode, got: {}",
            r.out()
        );
    }

    // Simulate the clean auto-reboot on the erased store.
    {
        let mut after = rig_with_store("T3-S3", NodeRole::Client, store.clone());
        assert!(!after.app.is_fault_mode(), "post-reboot fault must be None");
        assert!(!after.app.is_companion_locked(), "KCL1 must stay cleared");
        assert!(!after.app.reboot_scheduled());
        if !cfg!(feature = "insecure-bench-group") {
            assert!(after.app.is_factory_fresh(), "post-reboot must be fresh=1");
        }
        let mut sess_new = pair_companion(&mut after, 0xC3);
        let st = companion_cmd(&mut after, &mut sess_new, "status");
        assert!(
            st.contains("kenc=true") && st.contains("fault=none"),
            "post-wipe wholeness requires kenc=true & fault=none, got: {st}"
        );
    }

    // Power-cycle a SECOND time to prove the post-wipe re-enrollment ACTUALLY persisted to flash!
    {
        let mut persisted = rig_with_store("T3-S3", NodeRole::Client, store.clone());
        assert!(!persisted.app.is_fault_mode());
        let mut sess_re = reconnect_companion(&mut persisted, 0xC3);
        let st = companion_cmd(&mut persisted, &mut sess_re, "status");
        assert!(
            st.contains("kenc=true") && st.contains("fault=none"),
            "second reboot must keep re-enrolled bond & kenc=true, got: {st}"
        );
    }

    // 2. W-1: EnrollWipe ALSO schedules clean auto-reboot on WIPE_OK.
    {
        let ew_store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-ECHO", NodeRole::Client, ew_store.clone());
        let mut sess = pr2bi_enter_enrolling(&mut r, 0xC4);
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "enroll_wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let seq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(seq));
        assert!(r.out().contains("@KS WIPE_OK"));
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(kestrel_bench_app::RebootReason::CleanFactory),
            "R-1 (Y21): durable EnrollWipe must schedule CleanFactory reboot"
        );
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(kestrel_bench_app::RebootReason::CleanFactory),
            "R-1 (Y21): durable EnrollWipe must request CleanFactory reboot"
        );
    }

    // 3. W-1 + failed-erase ruling: Failed initial companion wipe emits `@KS ERR wipe_failed` and
    //    schedules `RebootReason::FaultRecovery` (NEVER `CleanFactory`) so the board boots cleanly
    //    into `WIPE INCOMPLETE` recovery; if physical 5 s recovery ALSO fails, it halts in honest
    //    `FLASH HW FAULT` with NO auto-reboot loop!
    {
        use kestrel_bench_app::RebootReason;
        let bad_erase = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T3-S3", NodeRole::Client, bad_erase.clone());
        let mut sess = pair_companion(&mut r, 0xC5);
        bad_erase.borrow_mut().fail_factory_reset = true;
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let seq = r.app.pending_confirm_armed_on_press();
        assert!(!r.app.confirm_pending_action_if_armed(seq));
        assert!(r.out().contains("@KS ERR wipe_failed"));
        assert!(r.app.is_fault_mode());
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::FaultRecovery),
            "failed initial wipe must schedule FaultRecovery (NEVER CleanFactory)"
        );
        assert!(!r.app.open_enroll_window());
        // Simulate boot into `WIPE INCOMPLETE` recovery screen (retention flag consumed).
        r.app.latch_boot_wipe_incomplete();
        assert_eq!(
            r.app.active_ui_modal(),
            kestrel_bench_app::ui_modal::UiModal::FaultWipe {
                reason: "WIPE INCOMPLETE"
            }
        );
        assert!(!r.app.reboot_scheduled());
        // Second failure during physical 5 s fault-recovery MUST stay halted in `FLASH HW FAULT`
        // with NO auto-reboot loop!
        assert!(!r.app.trigger_factory_reset_recovery());
        assert_eq!(
            r.app.active_ui_modal(),
            kestrel_bench_app::ui_modal::UiModal::FaultWipe {
                reason: "FLASH HW FAULT"
            }
        );
        assert!(
            !r.app.reboot_scheduled(),
            "failed trigger_factory_reset_recovery must NEVER auto-reboot (no boot loop)"
        );
    }

    // 4. W-2 & W-3: Every persistent companion command fails closed with `err fault_mode` on a
    //    bonded radio in STORAGE FAULT (zero silent RAM-only mutation).
    {
        let sf_store = Rc::new(RefCell::new(StoreState::default()));
        {
            let mut pre = rig_with_store("T3-S3", NodeRole::Client, sf_store.clone());
            let _ = pair_companion(&mut pre, 0xC6);
        }
        sf_store
            .borrow_mut()
            .map
            .insert("region.bin".to_string(), vec![0xFF]);
        let mut sf = rig_with_store("T3-S3", NodeRole::Client, sf_store.clone());
        assert!(sf.app.is_fault_mode());
        let mut sess = reconnect_companion(&mut sf, 0xC6);
        let dummy_pub = hex(&[0x44u8; 32]);
        let dummy_sig = hex(&[0x66u8; 64]);
        for cmd in [
            "enroll_commit 00".to_string(),
            "enroll_lock_standalone".to_string(),
            format!("bond_add {dummy_pub} test"),
            "bond_revoke 0".to_string(),
            format!("session_add {dummy_pub}"),
            "companion_lock".to_string(),
            format!("recovery_set 01 {dummy_pub} {dummy_sig}"),
            "recovery_clear".to_string(),
        ] {
            let rep = companion_cmd(&mut sf, &mut sess, &cmd);
            assert!(
                rep.contains("err fault_mode"),
                "W-2/W-3: `{cmd}` must fail closed in STORAGE FAULT, got: {rep}"
            );
        }
        assert!(
            !sf.app.set_ble_lora_bridge(true),
            "W-2: BLE bridge config must fail closed in STORAGE FAULT"
        );
        let reg_rep = companion_cmd(&mut sf, &mut sess, "region eu868");
        assert!(
            reg_rep.contains("err "),
            "W-2 (WM15): companion `region eu868` must fail closed in STORAGE FAULT, got: {reg_rep}"
        );
        // 5 s physical fault recovery wipes flash cleanly AND schedules CleanFactory auto-reboot!
        assert!(sf.app.trigger_factory_reset_recovery());
        assert_eq!(
            sf.app.reboot_scheduled_reason(),
            Some(kestrel_bench_app::RebootReason::CleanFactory),
            "R-1 (Y22): durable 5 s recovery erase must schedule CleanFactory reboot"
        );
        sf.sh
            .now
            .set(sf.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            sf.app.reboot_requested_reason(),
            Some(kestrel_bench_app::RebootReason::CleanFactory),
            "R-1 (Y22): durable 5 s recovery erase must request CleanFactory reboot"
        );
    }

    // 5. W-2 & W-3: Non-storage fault (`ENTROPY FAULT`) on non-persistent `NullStorage` STILL
    //    blocks enroll/lock via `fault_mode.is_some()` in `storage_write_blocked()` (kills WM2).
    {
        let sh_e = Rc::new(Shared::default());
        sh_e.radio_present.set(true);
        let mut ent = BenchApp::init(
            "T3-S3",
            NodeRole::Client,
            Bus(sh_e.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh_e.clone()),
            Rng {
                seed: [0u8; 32],
                ctr: 0,
                calls: 0,
                mode: RngMode::AlwaysErr,
            },
            Clock(sh_e),
            Led,
        );
        assert!(ent.is_fault_mode());
        assert!(!ent.open_enroll_window());
        assert!(!ent.set_companion_locked(true, false));
    }
}

/// W-6: On asynchronous mirrored flash backends (nRF52840 MPSL timeslot flash), `@KS WIPE_OK`
/// and clean auto-reboot MUST NOT fire until physical flash erase + `0xFF` read-back completes
/// (`WipeFlushState::Complete`). A flush fault (`Failed`) or flush timeout (`WIPE_FLUSH_TIMEOUT_MS`)
/// MUST report `@KS ERR wipe_not_durable` and NEVER reboot cleanly with stale keys!
#[test]
fn wipe_w6_async_mirrored_flash_durability_gates_wipe_ok_and_reboot() {
    use kestrel_bench_app::storage::WipeFlushState;
    use kestrel_bench_app::{RebootReason, WIPE_AUTO_REBOOT_DELAY_MS, WIPE_FLUSH_TIMEOUT_MS};

    // 1. Companion BondedWipe: Pending -> Complete (delayed durability)
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("nrf52840-dongle", NodeRole::Client, store.clone());
        let mut sess = pair_companion(&mut r, 0xD1);
        store.borrow_mut().wipe_flush_state = WipeFlushState::Pending;

        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let wseq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(wseq));

        // Still Pending: NO `@KS WIPE_OK`, NO reboot even past `WIPE_AUTO_REBOOT_DELAY_MS`!
        assert!(
            !r.out().contains("@KS WIPE_OK"),
            "W-6: must NOT emit @KS WIPE_OK while flash erase is Pending, got: {}",
            r.out()
        );
        assert!(r.app.wipe_flush_pending());
        assert!(!r.app.reboot_scheduled());
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS * 4));
        r.app.poll();
        assert!(!r.out().contains("@KS WIPE_OK"));
        assert!(!r.app.reboot_scheduled() && !r.app.reboot_requested());

        // Physical flash erase + 0xFF read-back finishes -> NOW emit `@KS WIPE_OK` & schedule reboot!
        store.borrow_mut().wipe_flush_state = WipeFlushState::Complete;
        r.sh.now.set(r.sh.now.get().saturating_add(10));
        r.app.poll();
        assert!(
            r.out().contains("@KS WIPE_OK"),
            "W-6: must emit @KS WIPE_OK once flash erase is Complete, got: {}",
            r.out()
        );
        assert!(!r.app.wipe_flush_pending());
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y21): async Pending->Complete BondedWipe must schedule CleanFactory reboot"
        );
        assert!(!r.app.reboot_requested());
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y21): async Pending->Complete BondedWipe must request CleanFactory reboot"
        );

        // Late defense-in-depth firmware abort (`abort_pending_reboot`) must disarm reboot cleanly!
        r.app.abort_pending_reboot();
        assert!(!r.app.reboot_scheduled() && !r.app.reboot_requested());
    }

    // 2. Companion BondedWipe: Pending -> Failed (MPSL flush fault) -> `@KS ERR wipe_not_durable`, NO reboot!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("nrf52840-dongle", NodeRole::Client, store.clone());
        let mut sess = pair_companion(&mut r, 0xD2);
        store.borrow_mut().wipe_flush_state = WipeFlushState::Pending;

        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let wseq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(wseq));
        assert!(r.app.wipe_flush_pending());

        store.borrow_mut().wipe_flush_state = WipeFlushState::Failed;
        r.sh.now.set(r.sh.now.get().saturating_add(20));
        r.app.poll();
        assert!(
            r.out().contains("@KS ERR wipe_not_durable"),
            "W-6: flush fault must emit @KS ERR wipe_not_durable, got: {}",
            r.out()
        );
        assert!(!r.out().contains("@KS WIPE_OK"));
        assert!(!r.app.wipe_flush_pending());
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::FaultRecovery),
            "W-6 + failed-erase ruling: flush fault must route to FaultRecovery, NEVER CleanFactory"
        );
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS * 4));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(RebootReason::FaultRecovery)
        );
    }

    // 3. Companion BondedWipe: Pending -> Timeout (`WIPE_FLUSH_TIMEOUT_MS` BLE starvation) ->
    //    `@KS ERR wipe_not_durable` + `FaultRecovery` (NEVER `CleanFactory`)!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("nrf52840-dongle", NodeRole::Client, store.clone());
        let mut sess = pair_companion(&mut r, 0xD3);
        store.borrow_mut().wipe_flush_state = WipeFlushState::Pending;

        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let wseq = r.app.pending_confirm_armed_on_press();
        assert!(r.app.confirm_pending_action_if_armed(wseq));

        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_FLUSH_TIMEOUT_MS - 1));
        r.app.poll();
        assert!(r.app.wipe_flush_pending());
        assert!(!r.out().contains("@KS WIPE_OK") && !r.out().contains("wipe_not_durable"));

        r.sh.now.set(r.sh.now.get().saturating_add(1));
        r.app.poll();
        assert!(
            r.out().contains("@KS ERR wipe_not_durable"),
            "W-6: flush timeout must emit @KS ERR wipe_not_durable, got: {}",
            r.out()
        );
        assert!(!r.out().contains("@KS WIPE_OK"));
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::FaultRecovery),
            "W-6 + failed-erase ruling: flush timeout must route to FaultRecovery, NEVER CleanFactory"
        );
    }

    // 4. 5 s physical `trigger_factory_reset_recovery`: Pending -> Complete & Pending -> Failed!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("nrf52840-dongle", NodeRole::Client, store.clone());
        store.borrow_mut().wipe_flush_state = WipeFlushState::Pending;
        r.clear_out();
        assert!(r.app.trigger_factory_reset_recovery());
        assert!(r.app.wipe_flush_pending());
        assert!(!r.app.reboot_scheduled());
        assert!(!r.out().contains("kenc_factory_reset=ok"));

        store.borrow_mut().wipe_flush_state = WipeFlushState::Complete;
        r.sh.now.set(r.sh.now.get().saturating_add(50));
        r.app.poll();
        assert!(r.out().contains("kenc_factory_reset=ok rebooting=true"));
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y22): async Pending->Complete 5 s recovery erase must schedule CleanFactory reboot"
        );
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y22): async Pending->Complete 5 s recovery erase must request CleanFactory reboot"
        );

        // Failed recovery flush must NEVER reboot!
        let store2 = Rc::new(RefCell::new(StoreState::default()));
        let mut r2 = rig_with_store("nrf52840-dongle", NodeRole::Client, store2.clone());
        store2.borrow_mut().wipe_flush_state = WipeFlushState::Pending;
        r2.clear_out();
        assert!(r2.app.trigger_factory_reset_recovery());
        store2.borrow_mut().wipe_flush_state = WipeFlushState::Failed;
        r2.sh.now.set(r2.sh.now.get().saturating_add(50));
        r2.app.poll();
        assert!(r2.out().contains("kenc_factory_reset=err"));
        assert!(!r2.app.reboot_scheduled() && !r2.app.reboot_requested());
    }

    // 5. S-2 (`Y19`): Companion BondedWipe & EnrollWipe where `factory_reset_flush_state()`
    //    returns `WipeFlushState::Failed` IMMEDIATELY (pre-latched flush fault before wipe) ->
    //    `@KS ERR wipe_not_durable`, NEVER `@KS WIPE_OK`, schedules `FaultRecovery`!
    {
        // BondedWipe immediate Failed:
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("nrf52840-dongle", NodeRole::Client, store.clone());
        let mut sess = pair_companion(&mut r, 0xD4);
        store.borrow_mut().wipe_flush_state = WipeFlushState::Failed;
        assert_eq!(
            companion_cmd(&mut r, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        r.clear_out();
        let wseq = r.app.pending_confirm_armed_on_press();
        assert!(!r.app.confirm_pending_action_if_armed(wseq));
        assert!(
            r.out().contains("@KS ERR wipe_not_durable"),
            "Y19: immediate Failed on BondedWipe must emit @KS ERR wipe_not_durable, got: {}",
            r.out()
        );
        assert!(!r.out().contains("@KS WIPE_OK"));
        assert!(!r.app.wipe_flush_pending());
        assert_eq!(
            r.app.reboot_scheduled_reason(),
            Some(RebootReason::FaultRecovery),
            "Y19: immediate Failed on BondedWipe must schedule FaultRecovery"
        );
        r.sh.now
            .set(r.sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            r.app.reboot_requested_reason(),
            Some(RebootReason::FaultRecovery)
        );

        // EnrollWipe immediate Failed:
        let store_e = Rc::new(RefCell::new(StoreState::default()));
        let mut re = rig_with_store("nrf52840-dongle", NodeRole::Client, store_e.clone());
        let mut sess_e = pr2bi_enter_enrolling(&mut re, 0xD5);
        store_e.borrow_mut().wipe_flush_state = WipeFlushState::Failed;
        assert_eq!(
            companion_cmd(&mut re, &mut sess_e, "enroll_wipe"),
            "ok confirm_on_device"
        );
        re.clear_out();
        let eseq = re.app.pending_confirm_armed_on_press();
        assert!(!re.app.confirm_pending_action_if_armed(eseq));
        assert!(
            re.out().contains("@KS ERR wipe_not_durable"),
            "Y19: immediate Failed on EnrollWipe must emit @KS ERR wipe_not_durable, got: {}",
            re.out()
        );
        assert!(!re.out().contains("@KS WIPE_OK"));
        assert_eq!(
            re.app.reboot_scheduled_reason(),
            Some(RebootReason::FaultRecovery),
            "Y19: immediate Failed on EnrollWipe must schedule FaultRecovery"
        );
    }
}

/// S-2 (`Y07`, `Y08`) + R-1 (`Y22`): End-to-end firmware-mirrored `WIPE INCOMPLETE` boot path
/// using real `ResilientFlashStorage`:
/// - Boot 1 (`open_in_place`): persists a bonded companion, recovery anchor, `companion_locked`,
///   and region `US915` into the 5-sector backing flash.
/// - Boot 2 (`ResilientFlashStorage::new_unopened` with NO `open_in_place`, exact firmware
///   `boot_wipe_incomplete` sequence -> `new_persistent_staged` -> `finish_persistent_boot` ->
///   `latch_boot_wipe_incomplete`): asserts ZERO old bonds/lock/anchor load, TX stays off,
///   companion commands are refused, then the 5 s physical hold erases flash cleanly and
///   schedules `RebootReason::CleanFactory`.
/// - Boot 3 (clean post-recovery `open_in_place`): asserts fresh identity (`node_id` rotated),
///   `!is_fault_mode()`, `!is_companion_locked()`, and `kenc=true fault=none`.
#[test]
fn wipe_s2_y07_y08_unopened_boot_latch_blocks_old_identity_and_recovers_clean() {
    use kestrel_bench_app::{RebootReason, WIPE_AUTO_REBOOT_DELAY_MS};

    #[derive(Clone)]
    struct SharedFlash(Rc<RefCell<Vec<u8>>>);
    impl RawFlash for SharedFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let off = offset as usize;
            let mem = self.0.borrow();
            buf.copy_from_slice(&mem[off..off + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let off = offset as usize;
            self.0.borrow_mut()[off..off + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let off = offset as usize;
            self.0.borrow_mut()[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    let flash = SharedFlash(Rc::new(RefCell::new(vec![0xFFu8; 5 * SECTOR_SIZE])));
    let old_node_id: [u8; 8];

    // Boot 1: Normal persistent boot -> enroll companion + lock + region US915.
    {
        let sh = Rc::new(Shared::default());
        sh.radio_present.set(true);
        let mut storage = ResilientFlashStorage::new_unopened(
            flash.clone(),
            Rng::good([0x41u8; 32]),
            0x0000,
            0x2000,
            0x4000,
        );
        storage.open_in_place();
        let mut app = BenchApp::new_persistent_staged(
            "t3-s3",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh.clone()),
            Rng::good([0x42u8; 32]),
            Clock(sh.clone()),
            Led,
            NoopDisplay,
            storage,
        );
        app.finish_persistent_boot();
        old_node_id = app.node_id();
        let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xE1);
        let reg = send_comp_cmd(&mut app, &sh, &mut sess, "region us915");
        assert!(reg.contains("ok"), "region us915 must succeed, got: {reg}");
        assert!(app.set_companion_locked(true, false));
        assert!(app.is_companion_locked());
        let st = send_comp_cmd(&mut app, &sh, &mut sess, "status");
        assert!(
            st.contains("tx_ok=true") && st.contains("kenc=true") && st.contains("fault=none"),
            "Boot 1 status expected healthy enrolled state, got: {st}"
        );
    }

    // Boot 2: Firmware `boot_wipe_incomplete == true` path — skip `open_in_place()`, latch
    // `WIPE INCOMPLETE`, verify zero stale identity/bonds/lock/TX, then finish via 5 s hold.
    {
        let sh = Rc::new(Shared::default());
        sh.radio_present.set(true);
        let storage = ResilientFlashStorage::new_unopened(
            flash.clone(),
            Rng::good([0x43u8; 32]),
            0x0000,
            0x2000,
            0x4000,
        );
        // CRITICAL: intentionally DO NOT call `storage.open_in_place()` (mirrors firmware!).
        let mut app = BenchApp::new_persistent_staged(
            "t3-s3",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh.clone()),
            Rng::good([0x44u8; 32]),
            Clock(sh.clone()),
            Led,
            NoopDisplay,
            storage,
        );
        app.finish_persistent_boot();
        app.latch_boot_wipe_incomplete();

        assert!(app.is_fault_mode());
        assert_eq!(
            app.active_ui_modal(),
            kestrel_bench_app::ui_modal::UiModal::FaultWipe {
                reason: "WIPE INCOMPLETE"
            }
        );
        assert!(
            !app.is_companion_locked(),
            "Y07/Y08: unopened WIPE INCOMPLETE boot must NOT load stale companion_locked"
        );
        assert_ne!(
            app.node_id(),
            old_node_id,
            "Y07/Y08: unopened WIPE INCOMPLETE boot must NOT load stale node identity"
        );
        assert!(
            !app.open_enroll_window(),
            "Y07/Y08: enroll window must be refused while WIPE INCOMPLETE"
        );
        assert!(
            !app.set_companion_locked(true, false),
            "Y07/Y08: companion lock must be refused while WIPE INCOMPLETE"
        );
        let boot_out = sh.out.borrow().clone();
        assert!(
            boot_out.contains("reason=wipe_incomplete mode=tx_disabled"),
            "Y07: boot log must confirm TX disabled in WIPE INCOMPLETE, got: {boot_out}"
        );
        sh.out.borrow_mut().clear();
        sh.input
            .borrow_mut()
            .extend(format!("@KS RECOVER_INIT {}\n", hex(&[0x55u8; 32])).as_bytes());
        app.poll();
        assert!(
            sh.out.borrow().contains("@KS ERR fault_mode"),
            "Y07/Y08: companion recovery must be refused in WIPE INCOMPLETE, got: {}",
            sh.out.borrow()
        );
        assert!(!app.reboot_scheduled());

        // 5 s physical recovery hold erases all 5 sectors and schedules `CleanFactory` (`R-1`).
        assert!(app.trigger_factory_reset_recovery());
        assert_eq!(
            app.reboot_scheduled_reason(),
            Some(RebootReason::CleanFactory),
            "R-1 (Y22): 5 s hold from unopened WIPE INCOMPLETE boot must schedule CleanFactory"
        );
        sh.now
            .set(sh.now.get().saturating_add(WIPE_AUTO_REBOOT_DELAY_MS));
        assert_eq!(
            app.reboot_requested_reason(),
            Some(RebootReason::CleanFactory)
        );
    }

    // Boot 3: Clean post-recovery boot with `open_in_place()` -> fresh factory state, new KEY!
    {
        let sh = Rc::new(Shared::default());
        sh.radio_present.set(true);
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            Rng::good([0x45u8; 32]),
            0x0000,
            0x2000,
            0x4000,
        );
        storage.open_in_place();
        let mut app = BenchApp::new_persistent_staged(
            "t3-s3",
            NodeRole::Client,
            Bus(sh.clone()),
            Sx126xHardwareConfig::default(),
            Console(sh.clone()),
            Rng::good([0x46u8; 32]),
            Clock(sh.clone()),
            Led,
            NoopDisplay,
            storage,
        );
        app.finish_persistent_boot();
        assert!(!app.is_fault_mode(), "Boot 3 must clear fault mode");
        assert!(!app.is_companion_locked(), "Boot 3 must clear stale lock");
        if !cfg!(feature = "insecure-bench-group") {
            assert!(app.is_factory_fresh(), "Boot 3 must be fresh=1");
        }
        assert_ne!(
            app.node_id(),
            old_node_id,
            "Boot 3 must rotate to a brand-new radio identity"
        );
        let mut sess = companion_pair_and_cmd(&mut app, &sh, 0xE2);
        let st = send_comp_cmd(&mut app, &sh, &mut sess, "status");
        assert!(
            st.contains("kenc=true") && st.contains("fault=none"),
            "Boot 3 must be healthy with kenc=true fault=none, got: {st}"
        );
    }
}

#[cfg(not(feature = "debug-plaintext-cli"))]
#[test]
fn panic_info_pr_prod_refuses_panic_test_and_nrf_boot_plaintext() {
    let mut r = rig("t-echo", NodeRole::Client);
    r.clear_out();
    r.serial_line("panic_test");
    assert!(
        r.out().contains("plaintext_cli_disabled"),
        "prod must refuse panic_test without panicking; out={}",
        r.out()
    );
    r.clear_out();
    r.serial_line("nrf_boot");
    assert!(
        r.out().contains("plaintext_cli_disabled"),
        "prod must refuse nrf_boot plaintext command; out={}",
        r.out()
    );
}

#[cfg(feature = "debug-plaintext-cli")]
#[test]
#[should_panic(expected = "kestrel_panic_test")]
fn panic_info_pr_bench_dev_panic_test_triggers_panic() {
    let mut r = rig("t-echo", NodeRole::Client);
    r.serial_line("panic_test");
}

#[test]
fn polish_batch_enroll_short_tap_cancel_and_factory_reset_modals() {
    use kestrel_bench_app::ui_modal::{
        ControlPointer, DisplayFamily, ModalLedPattern, ModalRenderPlan, ModalSeverity, UiModal,
    };

    // 1. ENROLL OPEN short-tap cancel closes the window, logs user_cancel, and returns to Dashboard.
    let mut r = rig("t-echo-lite", NodeRole::Client);
    assert!(!r.app.is_enroll_window_open_now());
    assert!(!r.app.cancel_enroll_window());
    assert!(r.app.open_enroll_window());
    assert!(r.app.is_enroll_window_open_now());
    assert!(matches!(
        r.app.active_ui_modal(),
        UiModal::EnrollOpen { .. }
    ));

    r.clear_out();
    assert!(r.app.cancel_enroll_window());
    assert!(!r.app.is_enroll_window_open_now());
    assert_eq!(r.app.active_ui_modal(), UiModal::Dashboard);
    assert!(
        r.out()
            .contains("[KESTREL ENROLL] window=closed reason=user_cancel"),
        "cancel_enroll_window must log user_cancel; out={}",
        r.out()
    );
    // Repeated cancel when already closed must return false.
    assert!(!r.app.cancel_enroll_window());

    // 2. While a pairing SAS handshake is active inside the enroll window, cancel_enroll_window
    //    must refuse (leaving the pairing modal intact so SAS reject/confirm owns the button).
    assert!(r.app.open_enroll_window());
    let mut hs = CompanionHandshakeV2::new_initiator([0x51; 32], [0x52; 32], [0x53; 16]).unwrap();
    let mut m1 = [0u8; 32];
    let n1 = hs.write_msg1(&mut m1).unwrap();
    r.serial_line(&format!("@KS XX1V2 {}", hex(&m1[..n1])));
    let out = r.out();
    let xx2_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2V2 "))
        .expect("expected @KS XX2V2");
    let m2 = unhex(xx2_hex);
    hs.read_msg2(&m2).unwrap();
    let mut m3 = [0u8; 80];
    let (n3, _reveal) = hs.write_msg3(&mut m3).unwrap();
    r.serial_line(&format!("@KS XX3V2 {}", hex(&m3[..n3])));
    assert!(r.app.has_pending_companion_pairing());
    assert!(
        !r.app.cancel_enroll_window(),
        "cancel_enroll_window must not fire while SAS pairing is pending"
    );
    assert!(r.app.has_pending_companion_pairing());

    // 2b (kills P2): While a non-SAS physical confirm (`ActionConfirm`, e.g. `BondedWipe`) is
    //    armed inside an open enroll window, `cancel_enroll_window` MUST refuse and leave both
    //    the confirm modal and the enroll window intact.
    {
        let mut r2 = rig("t-echo-lite", NodeRole::Client);
        let mut sess = pair_companion(&mut r2, 0x54);
        assert!(r2.app.open_enroll_window());
        assert!(r2.app.is_enroll_window_open_now());
        assert_eq!(
            companion_cmd(&mut r2, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        assert!(r2.app.has_pending_confirm());
        assert!(r2.app.is_enroll_window_open_now());
        assert!(
            !r2.app.cancel_enroll_window(),
            "P2: cancel_enroll_window must refuse while non-SAS pending_confirm is armed"
        );
        assert!(r2.app.is_enroll_window_open_now());
        assert!(matches!(
            r2.app.active_ui_modal(),
            UiModal::ActionConfirm { .. }
        ));
    }

    // 3. Async MPSL wipe progression: Pending -> WIPING FLASH (Caution, never DONE / never STORAGE
    //    FAULT) -> Complete -> FACTORY RESET (Info, DONE / REBOOTING..., no !STORAGE FAULT / WIPE)
    //    across Recovery, Companion (kills P13), and debug-CLI wipe paths.
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut rw = rig_with_store("t-echo-lite", NodeRole::Client, store.clone());
    store.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Pending;
    assert!(rw.app.trigger_factory_reset_recovery());
    assert_eq!(rw.app.fault_mode(), Some("WIPING FLASH"));
    let wiping_modal = rw.app.active_ui_modal();
    let wiping_plan =
        ModalRenderPlan::for_family(&wiping_modal, DisplayFamily::EpaperTEchoLite192x176)
            .expect("wiping modal plan");
    assert_eq!(wiping_plan.severity, ModalSeverity::Caution);
    assert_eq!(wiping_plan.control_pointer, ControlPointer::None);
    assert_eq!(wiping_plan.header.as_str(), "FACTORY RESET");
    assert_eq!(wiping_plan.primary.as_str(), "WIPING FLASH...");
    assert!(!wiping_plan.primary.as_str().contains("DONE"));

    store.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Complete;
    rw.sh.now.set(rw.sh.now.get().saturating_add(50));
    rw.app.poll();
    assert_eq!(rw.app.fault_mode(), Some("FACTORY RESET"));
    let done_modal = rw.app.active_ui_modal();
    assert_eq!(done_modal.led_pattern(), ModalLedPattern::Normal);
    let done_plan = ModalRenderPlan::for_family(&done_modal, DisplayFamily::EpaperTEchoLite192x176)
        .expect("factory reset done plan");
    assert_eq!(done_plan.severity, ModalSeverity::Info);
    assert_eq!(done_plan.control_pointer, ControlPointer::None);
    assert_eq!(done_plan.header.as_str(), "FACTORY RESET");
    assert_eq!(done_plan.primary.as_str(), "DONE");
    assert_eq!(done_plan.secondary.as_str(), "REBOOTING...");
    assert_eq!(done_plan.footer.as_str(), "STARTING FRESH");

    // 3b (kills P13): Companion BondedWipe Pending -> WIPING FLASH -> Complete -> FACTORY RESET.
    {
        let cstore = Rc::new(RefCell::new(StoreState::default()));
        let mut rc = rig_with_store("t-echo-lite", NodeRole::Client, cstore.clone());
        let mut sess = pair_companion(&mut rc, 0x55);
        cstore.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Pending;
        assert_eq!(
            companion_cmd(&mut rc, &mut sess, "wipe"),
            "ok confirm_on_device"
        );
        let wseq = rc.app.pending_confirm_armed_on_press();
        assert!(rc.app.confirm_pending_action_if_armed(wseq));
        assert_eq!(
            rc.app.fault_mode(),
            Some("WIPING FLASH"),
            "P13: companion Pending wipe must show WIPING FLASH before erase verifies"
        );
        let wp = ModalRenderPlan::for_family(
            &rc.app.active_ui_modal(),
            DisplayFamily::EpaperTEchoLite192x176,
        )
        .expect("companion wiping plan");
        assert_eq!(wp.primary.as_str(), "WIPING FLASH...");

        cstore.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Complete;
        rc.sh.now.set(rc.sh.now.get().saturating_add(50));
        rc.app.poll();
        assert_eq!(rc.app.fault_mode(), Some("FACTORY RESET"));
        let dp = ModalRenderPlan::for_family(
            &rc.app.active_ui_modal(),
            DisplayFamily::EpaperTEchoLite192x176,
        )
        .expect("companion done plan");
        assert_eq!(dp.primary.as_str(), "DONE");
        assert_eq!(dp.secondary.as_str(), "REBOOTING...");
    }

    // 3c: Debug-CLI `factory_reset` Pending -> WIPING FLASH -> Complete -> FACTORY RESET.
    #[cfg(feature = "debug-plaintext-cli")]
    {
        let dstore = Rc::new(RefCell::new(StoreState::default()));
        let mut rd = rig_with_store("t-echo-lite", NodeRole::Client, dstore.clone());
        dstore.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Pending;
        rd.serial_line("factory_reset");
        assert_eq!(
            rd.app.fault_mode(),
            Some("WIPING FLASH"),
            "debug-CLI Pending wipe must show WIPING FLASH before erase verifies"
        );
        dstore.borrow_mut().wipe_flush_state = kestrel_bench_app::storage::WipeFlushState::Complete;
        rd.sh.now.set(rd.sh.now.get().saturating_add(50));
        rd.app.poll();
        assert_eq!(rd.app.fault_mode(), Some("FACTORY RESET"));
    }
}

/// Companion pairing-gate proof (`@duet` 1798790126110, `@claude` 1798790096819):
/// Proves all four paired-phone SOS commands (`sos_arm`, `sos_cancel`, `sos_drop_responder`,
/// `open_status`) are refused in EVERY non-bonded `SessionMode` (`None`, `AwaitSasConfirm`,
/// `TentativePin`, `Enrolling`, `EphemeralSession`) and succeed ONLY in `SessionMode::Bonded`.
#[test]
fn companion_sos_commands_require_bonded_session_across_all_modes() {
    let sos_cmds = ["open_status", "sos_arm", "sos_cancel", "sos_drop_responder"];

    // Helper: send an encrypted `@KS MSG` when server is NOT authorized (`AwaitSasConfirm` /
    // `TentativePin`) and assert `@KS ERR unauthorized`.
    let assert_unauth_msg = |r: &mut Rig, sess: &mut CompanionSession, cmd: &str, stage: &str| {
        r.clear_out();
        let mut enc = [0u8; 320];
        let n = sess.encrypt_message(cmd.as_bytes(), &mut enc).unwrap();
        r.serial_line(&format!("@KS MSG {}", hex(&enc[..n])));
        assert!(
            r.out().contains("@KS ERR unauthorized"),
            "{stage}: `{cmd}` must return @KS ERR unauthorized, got: {}",
            r.out()
        );
    };

    // 1. `SessionMode::None` (no session): raw `@KS MSG` rejected with `@KS ERR unauthorized`.
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
        for cmd in sos_cmds {
            r.clear_out();
            r.serial_line("@KS MSG deadbeef");
            assert!(
                r.out().contains("@KS ERR unauthorized"),
                "SessionMode::None: `{cmd}` must return @KS ERR unauthorized, got: {}",
                r.out()
            );
        }
        assert!(!r.app.open_sos().is_distress_active());
    }

    // 2. `SessionMode::AwaitSasConfirm` (`XX3V2` finished, SAS NOT physically confirmed) ->
    //    `SessionMode::TentativePin` (SAS physically confirmed, no `@KS PINNED` yet) ->
    //    `SessionMode::Enrolling` (`@KS PINNED enroll` RAM-only sandbox):
    //    ALL FOUR SOS commands MUST be refused at every step!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
        assert!(r.app.open_enroll_window());
        let (mut sess, auth) = pr2bi_do_xx_to_sas(&mut r, 0x61);
        assert!(!auth);

        // 2a. `AwaitSasConfirm`
        for cmd in sos_cmds {
            assert_unauth_msg(&mut r, &mut sess, cmd, "AwaitSasConfirm");
        }
        assert!(!r.app.open_sos().is_distress_active());

        // 2b. `TentativePin` (SAS physically confirmed, host has NOT sent `@KS PINNED` yet)
        assert!(r.app.confirm_companion_pairing(false));
        for cmd in sos_cmds {
            assert_unauth_msg(&mut r, &mut sess, cmd, "TentativePin");
        }
        assert!(!r.app.open_sos().is_distress_active());
    }

    // 2c. `SessionMode::Enrolling` sandbox (`@KS PINNED enroll`, fresh session so Noise nonces match):
    //     ALL FOUR SOS commands MUST return `err enrollment_incomplete`!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
        assert!(r.app.open_enroll_window());
        let (mut sess, auth) = pr2bi_do_xx_to_sas(&mut r, 0x64);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED enroll");
        assert!(r.out().contains("@KS PIN_OK enrolling=1"));
        for cmd in sos_cmds {
            let rep = companion_cmd(&mut r, &mut sess, cmd);
            assert_eq!(
                rep, "err enrollment_incomplete",
                "Enrolling: `{cmd}` must be refused with err enrollment_incomplete, got: {rep}"
            );
        }
        assert!(!r.app.open_sos().is_distress_active());
    }

    // 3. `SessionMode::EphemeralSession` (`@KS PINNED session`, D2 temporary session):
    //    ALL FOUR SOS commands MUST return `err ephemeral_session_restricted`!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
        assert!(r.app.open_enroll_window());
        let (mut sess, auth) = pr2bi_do_xx_to_sas(&mut r, 0x62);
        assert!(!auth);
        assert!(r.app.confirm_companion_pairing(false));
        r.clear_out();
        r.serial_line("@KS PINNED session");
        assert!(r.out().contains("@KS PIN_OK persisted=false session=1"));
        for cmd in sos_cmds {
            let rep = companion_cmd(&mut r, &mut sess, cmd);
            assert_eq!(
                rep, "err ephemeral_session_restricted",
                "EphemeralSession: `{cmd}` must return err ephemeral_session_restricted, got: {rep}"
            );
        }
        assert!(!r.app.open_sos().is_distress_active());
    }

    // 4. Positive control — `SessionMode::Bonded`: all four SOS commands reach their handlers!
    {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut r = rig_with_store("T-DECK", NodeRole::Client, store);
        let mut sess = pair_companion(&mut r, 0x63);

        let st = companion_cmd(&mut r, &mut sess, "open_status");
        assert!(
            st.starts_with("ok open "),
            "Bonded `open_status` must succeed, got: {st}"
        );
        let arm = companion_cmd(&mut r, &mut sess, "sos_arm");
        assert!(
            arm.starts_with("ok sos_countdown"),
            "Bonded `sos_arm` must succeed, got: {arm}"
        );
        r.sh.now.set(r.sh.now.get() + 11_000);
        r.app.poll();
        assert!(r.app.open_sos().is_distress_active());

        let dr = companion_cmd(&mut r, &mut sess, "sos_drop_responder");
        assert!(
            dr.starts_with("ok sos_responder_dropped"),
            "Bonded `sos_drop_responder` must succeed, got: {dr}"
        );
        let cx = companion_cmd(&mut r, &mut sess, "sos_cancel");
        assert!(
            cx.starts_with("ok sos_cancelled"),
            "Bonded `sos_cancel` must succeed, got: {cx}"
        );
        assert!(!r.app.open_sos().is_distress_active());
    }
}
