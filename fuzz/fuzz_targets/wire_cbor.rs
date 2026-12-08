// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_core::cbor::validate_deterministic_cbor;
use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN};

fuzz_target!(|data: &[u8]| {
    if let Ok(hdr) = FrameHeader::decode(data, LORA_MAX_FRAME_LEN) {
        let mut re = [0u8; 26];
        if hdr.encode(&mut re).is_ok() {
            assert_eq!(&re[..], &data[..26]);
        }
    }
    let _ = validate_deterministic_cbor(data);
});
