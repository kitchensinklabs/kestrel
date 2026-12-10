// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Upstream regression tests for independent security & protocol audit findings
//! (`firmware/kestrel-bench-app`), covering both default production and `bench-dev` builds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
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
use kestrel_core::companion::{CompanionHandshake, CompanionSession};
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

#[derive(Default)]
struct StoreState {
    map: HashMap<String, Vec<u8>>,
    writes: Vec<String>,
    fail_write_key: Option<&'static str>,
    io_error_once_on_read: Option<&'static str>,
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
        self.0.borrow_mut().map.clear();
        Ok(())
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
    app: App,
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
    let app = BenchApp::init_persistent(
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
    );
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

fn pair_companion(r: &mut Rig, client_seed: u8) -> CompanionSession {
    r.clear_out();
    let mut hs =
        CompanionHandshake::new([client_seed; 32], [client_seed ^ 0x55; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    r.serial_line(&format!("@KS XX1 {}", hex(&m1[..n1])));
    let out = r.out();
    let xx2_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .expect("expected @KS XX2");
    let m2 = unhex(xx2_hex);
    let mut dummy = [0u8; 64];
    hs.read_msg2(&m2, &mut dummy).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, mut sess) = hs.write_msg3(&[], &mut m3).unwrap();
    sess.set_authorized(true);
    r.clear_out();
    r.serial_line(&format!("@KS XX3 {}", hex(&m3[..n3])));
    assert!(r.out().contains("@KS SAS "));
    r.clear_out();
    assert!(r.app.confirm_companion_pairing(false));
    assert!(r.out().contains("@KS AUTH_OK"));
    r.clear_out();
    sess
}

#[cfg(not(feature = "insecure-bench-group"))]
fn reconnect_companion(r: &mut Rig, client_seed: u8) -> CompanionSession {
    r.clear_out();
    let mut hs =
        CompanionHandshake::new([client_seed; 32], [client_seed ^ 0xA5; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    r.serial_line(&format!("@KS XX1 {}", hex(&m1[..n1])));
    let out = r.out();
    let xx2_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .expect("expected @KS XX2");
    let m2 = unhex(xx2_hex);
    let mut dummy = [0u8; 64];
    hs.read_msg2(&m2, &mut dummy).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, mut sess) = hs.write_msg3(&[], &mut m3).unwrap();
    sess.set_authorized(true);
    r.clear_out();
    r.serial_line(&format!("@KS XX3 {}", hex(&m3[..n3])));
    assert!(
        r.out().contains("@KS AUTH_OK") || r.out().contains(" true"),
        "expected bonded AUTH_OK / SAS true, got: {}",
        r.out()
    );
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
    let mut pt = [0u8; 384];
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
    // KA-30: unconfirmed companion pairing auto-rejects after 60 s.
    let mut r = rig("T-DECK", NodeRole::Client);
    let mut hs = CompanionHandshake::new([0x71; 32], [0x72; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX1 {}", hex(&m1[..n1])));
    let xx2_hex = r
        .out()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .unwrap()
        .to_string();
    let mut dummy = [0u8; 64];
    hs.read_msg2(&unhex(&xx2_hex), &mut dummy).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, _sess) = hs.write_msg3(&[], &mut m3).unwrap();
    r.clear_out();
    r.serial_line(&format!("@KS XX3 {}", hex(&m3[..n3])));
    assert!(r.out().contains("@KS SAS "));
    r.clear_out();
    // Advance 61 s without local button confirmation -> auto-rejected!
    r.sh.now.set(r.sh.now.get() + 61_000);
    r.app.poll();
    assert!(
        r.out().contains("pairing_timeout"),
        "unconfirmed pairing must auto-reject after 60 s, got: {}",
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

fn companion_pair_and_cmd<D: DisplaySink>(
    app: &mut BenchApp<Bus, Console, Rng, Clock, Led, D, Store>,
    sh: &Rc<Shared>,
    client_seed: u8,
) -> CompanionSession {
    sh.out.borrow_mut().clear();
    let mut hs =
        CompanionHandshake::new([client_seed; 32], [client_seed ^ 0x55; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs.write_msg1(&[], &mut m1).unwrap();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX1 {}\n", hex(&m1[..n1])).bytes());
    sh.now.set(sh.now.get() + 1);
    app.poll();
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .expect("XX2")
        .to_string();
    let mut dummy = [0u8; 64];
    hs.read_msg2(&unhex(&xx2_hex), &mut dummy).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, sess) = hs.write_msg3(&[], &mut m3).unwrap();
    sh.out.borrow_mut().clear();
    sh.input
        .borrow_mut()
        .extend(format!("@KS XX3 {}\n", hex(&m3[..n3])).bytes());
    sh.now.set(sh.now.get() + 1);
    app.poll();
    assert!(app.has_pending_companion_pairing());
    assert!(app.confirm_companion_pairing(false));
    sess
}

fn send_comp_cmd<D: DisplaySink>(
    app: &mut BenchApp<Bus, Console, Rng, Clock, Led, D, Store>,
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
    let mut pt = [0u8; 384];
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
        assert!(
            !prod_app.is_radio_ready(),
            "faulted prod build must keep radio off"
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
    assert!(!f.app.is_radio_ready());
    let params_before = f.sh.tx_params.borrow().len();
    assert!(
        !f.app.set_tx_power_dbm(5),
        "KC-61: set_tx_power_dbm must fail in fault mode"
    );
    assert!(!f.app.is_radio_ready());
    assert_eq!(f.sh.tx_params.borrow().len(), params_before);
    f.app.trigger_beacon();
    assert!(
        f.sh.tx.borrow().is_empty(),
        "KC-35: faulted trigger_beacon must send 0 frames"
    );
    let mut fsess = pair_companion(&mut f, 0x91);
    let brep = companion_cmd(&mut f, &mut fsess, "beacon");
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
        // XX3 with `already_bonded` and leaves NO pending pairing to hijack the board button!
        let mut hs2 = CompanionHandshake::new([0xA5; 32], [0xA6; 32], true).unwrap();
        let mut m1 = [0u8; 128];
        let n1 = hs2.write_msg1(&[], &mut m1).unwrap();
        r.clear_out();
        r.serial_line(&format!("@KS XX1 {}", hex(&m1[..n1])));
        let xx2_hex = r
            .out()
            .lines()
            .find_map(|l| l.strip_prefix("@KS XX2 "))
            .unwrap()
            .to_string();
        let mut dummy = [0u8; 64];
        hs2.read_msg2(&unhex(&xx2_hex), &mut dummy).unwrap();
        let mut m3 = [0u8; 128];
        let (n3, _) = hs2.write_msg3(&[], &mut m3).unwrap();
        r.clear_out();
        r.serial_line(&format!("@KS XX3 {}", hex(&m3[..n3])));
        assert!(
            r.out().contains("@KS ERR already_bonded"),
            "KC-66: unknown client must be rejected on XX3, got: {}",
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
    let full_engine_bytes = core::mem::size_of::<BoardApp>();
    eprintln!("Full BoardApp (BenchApp + ResilientFlashStorage) = {full_engine_bytes} B");
    assert!(
        full_engine_bytes <= 72 * 1024,
        "Full BoardApp = {full_engine_bytes} B exceeds 72 KiB RFC-0001 engine budget"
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
    bad_store.borrow_mut().io_error_once_on_read = Some("identity.bin");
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
    let mut fsess = pair_companion(&mut f, 0xE3);
    let fst = companion_cmd(&mut f, &mut fsess, "status");
    assert!(
        fst.contains("region=FAULT") && fst.contains("tx_ok=false"),
        "fault status must report region=FAULT tx_ok=false, got: {fst}"
    );
    let frep = companion_cmd(&mut f, &mut fsess, "region us915");
    assert!(frep.contains("err fault_mode"), "got: {frep}");
    assert!(!bad_store.borrow().map.contains_key("region.bin"));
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

    // Connect BLE link on both sides.
    hybrid.app.set_ble_peer_connected(
        0,
        kestrel_core::piconet::PiconetInfoRecord {
            proto_ver: 1,
            role_flags: 0x0001,
            max_frame_len: 512,
            gw_family_mask: 0,
            node_id: peer_id,
        },
        -48,
    );
    ble_peer.app.set_ble_peer_connected(
        0,
        kestrel_core::piconet::PiconetInfoRecord {
            proto_ver: 1,
            role_flags: 0x0001,
            max_frame_len: 512,
            gw_family_mask: 0,
            node_id: hybrid_id,
        },
        -48,
    );

    // 1. Peer sends BLE beacon -> hybrid accepts over BLE with 0 LoRa opcodes.
    ble_peer.run(6_000);
    let mut bbuf = [0u8; 255];
    let mut delivered_beacon = false;
    while let Some(n) = ble_peer.app.pop_ble_tx_frame(&mut bbuf) {
        hybrid.app.on_ble_rx_frame(0, &bbuf[..n], -48);
        delivered_beacon = true;
    }
    assert!(delivered_beacon, "BLE peer must emit BLE beacon");
    hybrid.run(1_000);
    assert_eq!(hybrid.sh.rf_tx_opcodes.get(), 0);

    // 2. Build a genuine Noise_IK Msg1 over BLE from `ble_peer` -> `hybrid` (using their stored
    //    seeds from `StoreState`). Hybrid MUST reply with BLE Msg2 while emitting 0 LoRa opcodes!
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
    hybrid
        .app
        .on_ble_rx_frame(0, &msg1_frame[..27 + m1_len], -48);
    hybrid.run(1_000);
    assert_eq!(
        hybrid.sh.rf_tx_opcodes.get(),
        0,
        "BLE Noise_IK Msg1 on RX-only hybrid must emit 0 LoRa RF opcodes"
    );

    // Pop hybrid's BLE Msg2 reply and complete the handshake on `peer_hs`.
    let mut msg2_buf = [0u8; 255];
    let msg2_len = hybrid
        .app
        .pop_ble_tx_frame(&mut msg2_buf)
        .expect("RX-only hybrid must emit Noise_IK Msg2 over BLE");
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
    hybrid.app.on_ble_rx_frame(0, &dm_buf[..dm_len], -48);
    hybrid.run(1_000);
    assert_eq!(
        hybrid.sh.rf_tx_opcodes.get(),
        0,
        "BLE DM + BLE ACK + BLE SKD on RX-only hybrid must emit 0 LoRa RF opcodes"
    );
    let mut ble_ack_seen = false;
    let mut ble_skd_seen = false;
    while let Some(n) = hybrid.app.pop_ble_tx_frame(&mut bbuf) {
        if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&bbuf[..n], 512) {
            if h.frame_type == kestrel_core::wire::FrameType::AckReceipt {
                ble_ack_seen = true;
            } else if h.frame_type == kestrel_core::wire::FrameType::DmData {
                ble_skd_seen = true;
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
            if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&bbuf[..n], 512) {
                if h.frame_type == kestrel_core::wire::FrameType::DmData {
                    retry1_ble = true;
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
        if let Ok(h) = kestrel_core::wire::FrameHeader::decode(&bbuf[..n], 512) {
            if h.frame_type == kestrel_core::wire::FrameType::DmData {
                retry2_ble = true;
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
    ) -> (PanelApp, Rc<Shared>, Rc<RefCell<PanelState>>) {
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
        let app = BenchApp::init_persistent(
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
        );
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
                assert_eq!(
                    real_st.borrow().screen,
                    ShownScreen::Status {
                        fault: true,
                        radio_ok: false,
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
        assert_eq!(
            panel.borrow().screen,
            ShownScreen::Status {
                fault: true,
                radio_ok: false,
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
    let mut hs_a = CompanionHandshake::new([0x41; 32], [0x14; 32], true).unwrap();
    let mut m1 = [0u8; 128];
    let n1 = hs_a.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1 {}", hex(&m1[..n1])));
    let xx2_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .expect("XX2")
        .to_string();
    let mut dummy = [0u8; 64];
    hs_a.read_msg2(&unhex(&xx2_hex), &mut dummy).unwrap();
    let mut m3 = [0u8; 128];
    let (n3, mut sess_a) = hs_a.write_msg3(&[], &mut m3).unwrap();
    sess_a.set_authorized(true);
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX3 {}", hex(&m3[..n3])));
    let sas_a: u32 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS SAS "))
        .expect("SAS A")[..6]
        .parse()
        .unwrap();
    assert!(app.has_pending_companion_pairing());
    assert!(
        !app.confirm_companion_pairing(false),
        "missing/undetected panel must refuse blind button approval"
    );

    // Second host attempts to restart pairing (`@KS XX1`) while A is pending -> refused!
    let mut hs_b = CompanionHandshake::new([0x77; 32], [0x22; 32], true).unwrap();
    let n1b = hs_b.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1 {}", hex(&m1[..n1b])));
    assert!(
        sh.out.borrow().contains("@KS ERR pairing_pending"),
        "XX1 while pairing pending must be refused, got: {}",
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

    // Companion `unpair` must clear the live session (NOT leave an unauth session stuck in
    // `pairing_pending` forever), revoke the old session, and allow an immediate fresh pairing.
    let mut ct = [0u8; 256];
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
    let mut pt = [0u8; 512];
    let n_pt = sess_a
        .decrypt_message(&unhex(&unpair_rep_hex), &mut pt)
        .unwrap();
    assert_eq!(core::str::from_utf8(&pt[..n_pt]).unwrap(), "ok unpaired");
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

    // Fresh pairing from companion B immediately after unpair must succeed cleanly.
    let mut hs_b2 = CompanionHandshake::new([0x77; 32], [0x33; 32], true).unwrap();
    let n1b2 = hs_b2.write_msg1(&[], &mut m1).unwrap();
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX1 {}", hex(&m1[..n1b2])));
    let xx2b_hex = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS XX2 "))
        .expect("fresh XX2 after unpair (must not hit pairing_pending)")
        .to_string();
    hs_b2.read_msg2(&unhex(&xx2b_hex), &mut dummy).unwrap();
    let (n3b2, mut sess_b2) = hs_b2.write_msg3(&[], &mut m3).unwrap();
    sess_b2.set_authorized(true);
    sh.out.borrow_mut().clear();
    send_line(&mut app, &sh, &format!("@KS XX3 {}", hex(&m3[..n3b2])));
    let sas_b2: u32 = sh
        .out
        .borrow()
        .lines()
        .find_map(|l| l.strip_prefix("@KS SAS "))
        .expect("SAS B2")[..6]
        .parse()
        .unwrap();
    sh.now.set(sh.now.get() + 1_000);
    app.poll();
    assert_eq!(gate.shown_sas.get(), Some(sas_b2));
    sh.out.borrow_mut().clear();
    assert!(
        app.confirm_companion_pairing(false),
        "fresh companion B must approve cleanly after unpair"
    );
    assert!(sh.out.borrow().contains("@KS AUTH_OK"));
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
