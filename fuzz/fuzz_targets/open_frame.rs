// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_core::open::{
    is_distress_kind, parse_open_pre_verify, verify_open_frame, OpenFrameParams, OpenIdentity,
};
use kestrel_core::wire::{FrameHeader, FrameType, LORA_MAX_FRAME_LEN};

fuzz_target!(|data: &[u8]| {
    // 1. Pre-crypto wire gate & Open/SOS parser must never panic on any byte slice.
    if let Ok(parsed) = parse_open_pre_verify(data, LORA_MAX_FRAME_LEN) {
        assert_eq!(parsed.header.frame_type, FrameType::Open);
        assert!(parsed.header.is_broadcast);
        assert!(!parsed.header.want_ack);
        // Header round-trip must be exact on accepted frames.
        let mut hdr_re = [0u8; 26];
        assert!(parsed.header.encode(&mut hdr_re).is_ok());
        assert_eq!(&hdr_re[..], &data[..26]);
    }
    let _ = verify_open_frame(data, LORA_MAX_FRAME_LEN, 0);

    // 2. Fuzz header decode separately across all frame types.
    let _ = FrameHeader::decode(data, LORA_MAX_FRAME_LEN);

    // 3. When given >= 16 bytes, exercise sign + verify round-trip with fuzzed ext/text/kind.
    if data.len() >= 16 {
        let ed_seed = [0x42u8; 32];
        let x_seed = [0x24u8; 32];
        if let Ok(id) = OpenIdentity::derive_from_seeds(&ed_seed, &x_seed, u32::from(data[0])) {
            let kind = data[1];
            let hop_start = data[2] & 0x07;
            let mut inc = [0u8; 8];
            inc.copy_from_slice(&data[3..11]);
            let ext_len = usize::from(data[11] & 0x0F).min(data.len() - 12);
            let ext = &data[12..12 + ext_len];
            let text_raw = &data[12 + ext_len..];
            let text = core::str::from_utf8(text_raw).unwrap_or("");
            let mut out = [0u8; LORA_MAX_FRAME_LEN];
            let params = OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start,
                kind,
                incident_id: inc,
                secs_since_activation: 0,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext,
                position: None,
                gps_utc: None,
                challenge_echo: Some(0x1234_5678),
                text,
                include_dh_key: (data[0] & 1) != 0,
            };
            if let Ok(n) = id.build_frame(&params, LORA_MAX_FRAME_LEN, &mut out) {
                let v = verify_open_frame(&out[..n], LORA_MAX_FRAME_LEN, 0)
                    .expect("freshly built OPEN frame must verify");
                assert_eq!(v.parsed.ext, ext);
                if is_distress_kind(kind) {
                    assert!(text.starts_with(v.parsed.text));
                    assert!(v.parsed.text.len() <= text.len());
                } else {
                    assert_eq!(v.parsed.text, text);
                }
            }
        }
    }
});
