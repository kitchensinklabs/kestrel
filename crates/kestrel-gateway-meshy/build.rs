// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Build script for `kestrel-gateway-meshy`.
//!
//! When a `meshy` checkout is available (via `MESHY_DIR` env var or sibling `../../meshy`
//! relative to the Kestrel workspace root) along with a C++17 compiler and OpenSSL 3
//! headers, compiles the thin `extern "C"` bridge shim (`cpp/meshy_bridge_shim.cpp`)
//! plus `meshy`'s MeshCore and Kestrel implementation units into a static library and
//! enables `cfg(has_meshy_ffi)`.
//!
//! When building standalone without `meshy` checked out (e.g., isolated Kestrel CI),
//! this script cleanly leaves `has_meshy_ffi` unset so the pure-Rust RFC-0006
//! `MultiProtocolBridge` orchestration and trait abstractions compile and test with
//! zero external dependencies.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn locate_meshy_dir(manifest_dir: &Path) -> Option<PathBuf> {
    if let Ok(p) = env::var("MESHY_DIR") {
        let path = PathBuf::from(p);
        return path
            .join("include/meshy/protocols.h")
            .is_file()
            .then_some(path);
    }
    // Workspace root is ../../ from crates/kestrel-gateway-meshy; sibling is ../../../meshy
    if let Some(sibling) = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|p| p.join("meshy"))
    {
        if sibling.join("include/meshy/protocols.h").is_file() {
            return Some(sibling);
        }
    }
    None
}

fn has_openssl_headers(cxx: &str) -> bool {
    let Ok(out_dir) = env::var("OUT_DIR") else {
        return false;
    };
    let probe = PathBuf::from(&out_dir).join("probe_ossl.cpp");
    if std::fs::write(&probe, "#include <openssl/evp.h>\nint main(){return 0;}\n").is_err() {
        return false;
    }
    Command::new(cxx)
        .args(["-std=c++17", "-fsyntax-only"])
        .arg(&probe)
        .status()
        .is_ok_and(|s| s.success())
}

fn compile_obj(cxx: &str, src: &Path, obj: &Path, args: &[&str]) -> bool {
    let mut cmd = Command::new(cxx);
    cmd.args(["-std=c++17", "-O2", "-fPIC", "-c"]);
    cmd.args(args);
    cmd.arg(src).arg("-o").arg(obj);
    cmd.status().is_ok_and(|s| s.success())
}

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_meshy_ffi)");
    println!("cargo::rerun-if-env-changed=MESHY_DIR");
    println!("cargo::rerun-if-env-changed=CXX");
    println!("cargo::rerun-if-changed=cpp/meshy_bridge_shim.h");
    println!("cargo::rerun-if-changed=cpp/meshy_bridge_shim.cpp");

    let Ok(manifest_dir_str) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let manifest_dir = PathBuf::from(manifest_dir_str);
    let Some(meshy_dir) = locate_meshy_dir(&manifest_dir) else {
        return;
    };

    let cxx = env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    if !has_openssl_headers(&cxx) {
        return;
    }

    let Ok(out_dir_str) = env::var("OUT_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir_str);

    let meshy_inc = meshy_dir.join("include");
    let meshy_src = meshy_dir.join("src");
    let shim_inc = manifest_dir.join("cpp");

    let inc_meshy = format!("-I{}", meshy_inc.display());
    let inc_src = format!("-I{}", meshy_src.display());
    let inc_shim = format!("-I{}", shim_inc.display());

    let shim_obj = out_dir.join("meshy_bridge_shim.o");
    let mc_obj = out_dir.join("meshcore_impl.o");
    let ks_obj = out_dir.join("kestrel_impl.o");
    let mono_core_obj = out_dir.join("kestrel_monocypher_core.o");
    let mono_obj = out_dir.join("kestrel_monocypher.o");

    let ok = compile_obj(
        &cxx,
        &manifest_dir.join("cpp/meshy_bridge_shim.cpp"),
        &shim_obj,
        &[&inc_meshy, &inc_shim, "-DMESH_CRYPTO_USE_OPENSSL=1"],
    ) && compile_obj(
        &cxx,
        &meshy_src.join("meshcore_impl.cpp"),
        &mc_obj,
        &[&inc_meshy, "-DMESHY_MESHCORE_CRYPTO_USE_OPENSSL"],
    ) && compile_obj(
        &cxx,
        &meshy_src.join("kestrel_impl.cpp"),
        &ks_obj,
        &[
            &inc_meshy,
            &inc_src,
            "-DMESHY_KESTREL_CRYPTO_USE_MONOCYPHER",
        ],
    ) && compile_obj(
        &cxx,
        &meshy_src.join("kestrel_monocypher_core.cpp"),
        &mono_core_obj,
        &[&inc_meshy, &inc_src],
    ) && compile_obj(
        &cxx,
        &meshy_src.join("kestrel_monocypher.cpp"),
        &mono_obj,
        &[&inc_meshy, &inc_src],
    );

    if !ok {
        println!("cargo::warning=kestrel-gateway-meshy: C++17 meshy FFI shim failed to compile; building pure-Rust adapter only");
        return;
    }

    let archive = out_dir.join("libmeshy_bridge_shim.a");
    let ar_ok = Command::new("ar")
        .arg("crus")
        .arg(&archive)
        .arg(&shim_obj)
        .arg(&mc_obj)
        .arg(&ks_obj)
        .arg(&mono_core_obj)
        .arg(&mono_obj)
        .status()
        .is_ok_and(|s| s.success());
    if !ar_ok {
        return;
    }

    println!("cargo::rustc-link-search=native={}", out_dir.display());
    println!("cargo::rustc-link-lib=static=meshy_bridge_shim");
    println!("cargo::rustc-link-lib=dylib=crypto");
    println!("cargo::rustc-link-lib=dylib=stdc++");
    println!("cargo::rustc-cfg=has_meshy_ffi");
}
