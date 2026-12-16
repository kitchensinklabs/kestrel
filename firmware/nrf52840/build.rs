// SPDX-License-Identifier: Apache-2.0 OR MIT
#![allow(clippy::expect_used)] // Host build script: failing fast on missing OUT_DIR or I/O error is required.

use std::env;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let use_nordic = env::var_os("CARGO_FEATURE_DONGLE_NORDIC").is_some();
    // KC-96: Keep no `memory.x` in the crate root (renamed to `memory-adafruit.x`) so lld's
    // `INCLUDE memory.x` always resolves to `OUT_DIR/memory.x` for both Adafruit (0x00026000)
    // and Nordic Open USB Bootloader (0x00001000) layouts.
    let mem_bytes: &[u8] = if use_nordic {
        include_bytes!("memory-nordic.x")
    } else {
        include_bytes!("memory-adafruit.x")
    };
    File::create(out.join("memory.x"))
        .expect("create memory.x")
        .write_all(mem_bytes)
        .expect("write memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_DONGLE_NORDIC");
    println!("cargo:rerun-if-changed=memory-adafruit.x");
    println!("cargo:rerun-if-changed=memory-nordic.x");
}
