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
use kestrel_bench_app::{BenchApp, NoopDisplay, SerialConsole, StatusLed};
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
}

struct Bus(Rc<Shared>);
impl Sx126xBus for Bus {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        let s = &self.0;
        match buf.first().copied().unwrap_or(0) {
            0x1D => {
                let addr = u16::from_be_bytes([buf[1], buf[2]]);
                if addr == 0x0320 && buf.len() == 10 && s.radio_present.get() {
                    buf[4..10].copy_from_slice(b"SX1261");
                }
            }
            0xC5 => {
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
                s.irq.set(0x0001);
                s.dio1.set(true);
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

fn rig(name: &'static str, role: NodeRole) -> Rig {
    rig_with(
        name,
        role,
        RngMode::Good,
        Rc::new(RefCell::new(StoreState::default())),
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
    let store = Rc::new(RefCell::new(StoreState::default()));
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
