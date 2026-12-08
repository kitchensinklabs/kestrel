// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_core::crypto::verify_beacon;
use kestrel_core::ota::verify_ota_manifest;
use kestrel_core::storage::kenc_open;
use kestrel_node::admin::decode_admin_command;

fuzz_target!(|data: &[u8]| {
    let dek = [0x42u8; 32];
    let release_pk = [0x77u8; 32];
    let mut pt = [0u8; 512];

    let _ = verify_beacon(data);
    let _ = kenc_open(&dek, "identity.bin", data, &mut pt);
    let _ = verify_ota_manifest(data, &[release_pk], 0x3203_0001, 1);
    let _ = decode_admin_command(data);
});
