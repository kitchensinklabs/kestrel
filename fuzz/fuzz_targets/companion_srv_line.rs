// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_bench_app::companion_srv::{CompanionGateContext, CompanionReply, CompanionServer};
use kestrel_core::recovery::{
    decode_ksrk1, encode_ksrk1, CompanionLock, CompanionSlots, EnrollMeta, RecoveryAnchor,
    KCS1_MAX_LEN,
};
use kestrel_hal::{CryptoRng, RngError};

struct FuzzRng {
    state: u64,
    fail: bool,
}

impl FuzzRng {
    fn new(seed: u64, fail: bool) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
            fail,
        }
    }
}

impl CryptoRng for FuzzRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.fail {
            return Err(RngError);
        }
        for b in dest.iter_mut() {
            self.state = self
                .state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.state >> 56) as u8;
        }
        Ok(())
    }
}

fn encode_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // 0. Fuzz PR 2b-i KENC binary decoders (`KCS1`, `KRA1`, `KEM1`, `KCL1`) and `KSRK1` Bech32m.
    if let Ok(slots) = CompanionSlots::decode(data) {
        let mut re = [0u8; KCS1_MAX_LEN];
        let n = slots.encode(&mut re);
        let decoded2 = CompanionSlots::decode(&re[..n]).expect("re-encoded KCS1 must decode");
        assert_eq!(slots, decoded2);
    }
    if let Ok(anc) = RecoveryAnchor::decode(data) {
        assert_eq!(anc.is_factory(), anc.epoch == 0);
        let re = anc.encode();
        let dec2 = RecoveryAnchor::decode(&re).expect("re-encoded KRA1 must decode");
        assert_eq!(anc, dec2);
    }
    if let Ok(meta) = EnrollMeta::decode(data) {
        let re = meta.encode();
        assert_eq!(EnrollMeta::decode(&re).ok(), Some(meta));
    }
    if let Ok(lock) = CompanionLock::decode(data) {
        let re = lock.encode();
        assert_eq!(CompanionLock::decode(&re).ok(), Some(lock));
    }
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(ent) = decode_ksrk1(s) {
            let formatted = encode_ksrk1(&ent);
            let fstr = core::str::from_utf8(&formatted).expect("ascii KSRK1");
            assert_eq!(decode_ksrk1(fstr).ok(), Some(ent));
        }
    }

    let flags = data[0];
    let bonded = if (flags & 0x01) != 0 {
        Some([0x33u8; 32])
    } else {
        None
    };
    let mut srv = CompanionServer::new([0x22u8; 32], bonded);
    srv.set_local_confirm_supported((flags & 0x02) == 0);
    let mut gate = CompanionGateContext {
        enroll_window_open: (flags & 0x08) != 0,
        companion_locked: (flags & 0x10) != 0,
        has_pending_confirm: (flags & 0x20) != 0,
        node_id: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18],
    };
    let mut rng = FuzzRng::new(u64::from(flags), (flags & 0x04) != 0);

    // 1. Feed raw fuzz bytes as arbitrary UTF-8 lines split on newlines.
    if let Ok(text) = core::str::from_utf8(&data[1..]) {
        for raw_line in text.split('\n').take(32) {
            let line = raw_line.trim();
            let was_auth = srv.is_authorized();
            let op = line.split_ascii_whitespace().next().unwrap_or("");
            let rep = srv.handle_line_gated(line, &mut rng, gate);
            match rep {
                CompanionReply::DecryptedCommand { .. } => {
                    assert!(was_auth, "MSG decrypted without prior authorization");
                }
                CompanionReply::Error(reason) => {
                    if op == "XX1" || op == "XX3" {
                        assert_eq!(reason, "companion_v2_required");
                    }
                }
                _ => {
                    assert!(
                        op != "XX1" && op != "XX3",
                        "legacy v1 op must always return Error(companion_v2_required)"
                    );
                    assert!(op != "AUTH", "remote AUTH self-approval must never succeed");
                }
            }
        }
    }

    // 2. Structured state-machine action interpreter over remaining bytes (incl. PR 2b-i ops).
    let mut pos = 1usize;
    let mut steps = 0usize;
    while pos < data.len() && steps < 40 {
        let tag = data[pos];
        pos += 1;
        steps += 1;
        let take_len = if pos < data.len() {
            usize::from(data[pos]) % 160
        } else {
            0
        };
        if pos < data.len() {
            pos += 1;
        }
        let end = pos.saturating_add(take_len).min(data.len());
        let slice = &data[pos..end];
        pos = end;

        let mut line = String::new();
        match tag % 16 {
            0 => {
                line.push_str("XX1V2 ");
                encode_hex_into(slice, &mut line);
                let _ = srv.handle_line_gated(&line, &mut rng, gate);
            }
            1 => {
                line.push_str("XX3V2 ");
                encode_hex_into(slice, &mut line);
                let _ = srv.handle_line_gated(&line, &mut rng, gate);
            }
            2 => {
                line.push_str("XX1 ");
                encode_hex_into(slice, &mut line);
                match srv.handle_line_gated(&line, &mut rng, gate) {
                    CompanionReply::Error("companion_v2_required") => {}
                    _ => panic!("legacy XX1 must unconditionally fail with companion_v2_required"),
                }
            }
            3 => {
                line.push_str("XX3 ");
                encode_hex_into(slice, &mut line);
                match srv.handle_line_gated(&line, &mut rng, gate) {
                    CompanionReply::Error("companion_v2_required") => {}
                    _ => panic!("legacy XX3 must unconditionally fail with companion_v2_required"),
                }
            }
            4 => {
                let was_auth = srv.is_authorized();
                line.push_str("MSG ");
                encode_hex_into(slice, &mut line);
                if matches!(
                    srv.handle_line_gated(&line, &mut rng, gate),
                    CompanionReply::DecryptedCommand { .. }
                ) {
                    assert!(was_auth);
                }
            }
            5 => {
                let cmd = match (tag >> 4) % 3 {
                    0 => "PINNED",
                    1 => "PINNED enroll",
                    _ => "PINNED session",
                };
                let _ = srv.handle_line_gated(cmd, &mut rng, gate);
            }
            6 => {
                line.push_str("AUTH ");
                encode_hex_into(slice, &mut line);
                match srv.handle_line_gated(&line, &mut rng, gate) {
                    CompanionReply::Error(_) => {}
                    _ => panic!("remote AUTH must never authorize"),
                }
            }
            7 => {
                let sas = srv.active_sas().unwrap_or(0);
                let _ = srv.begin_tentative_approval(sas, (tag & 0x80) != 0);
            }
            8 => {
                let _ = srv.expire_pending_handshake();
            }
            9 => {
                let _ = srv.rollback_tentative_bond();
            }
            10 => {
                line.push_str("RECOVER_INIT ");
                encode_hex_into(slice, &mut line);
                let _ = srv.handle_line_gated(&line, &mut rng, gate);
            }
            11 => {
                line.push_str("RECOVER_PROOF ");
                encode_hex_into(slice, &mut line);
                let _ = srv.handle_line_gated(&line, &mut rng, gate);
            }
            12 => {
                let _ = srv.commit_enter_enrolling();
            }
            13 => {
                let _ = srv.commit_ephemeral_session();
            }
            14 => {
                gate.enroll_window_open = (tag & 0x10) != 0;
                gate.companion_locked = (tag & 0x20) != 0;
                gate.has_pending_confirm = (tag & 0x40) != 0;
            }
            _ => {
                if (tag & 0x40) != 0 {
                    srv.reject_pending_pairing();
                } else {
                    srv.unpair_bonded_client();
                }
            }
        }
    }
});
