// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::env;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let use_nordic = env::var_os("CARGO_FEATURE_DONGLE_NORDIC").is_some();
    let mem_bytes: &[u8] = if use_nordic {
        include_bytes!("memory-nordic.x")
    } else {
        include_bytes!("memory.x")
    };
    File::create(out.join("memory.x"))
        .expect("create memory.x")
        .write_all(mem_bytes)
        .expect("write memory.x");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");
    println!("cargo:rerun-if-changed=memory-nordic.x");
}
