// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Build-time provenance metadata (`KA-56`): embeds git short commit (with `-dirty` suffix),
//! build flavour (`prod` vs `bench-dev`), and compiled Cargo feature list into `kestrel-bench-app`.

use std::path::Path;
use std::process::Command;

fn git_stdout(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    Some(s.trim().to_string())
}

fn emit_rerun_tree(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name == "target" || name == ".git" {
                    continue;
                }
            }
            emit_rerun_tree(&path);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if ext == "rs" || ext == "toml" {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=KESTREL_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    println!("cargo:rerun-if-changed=Cargo.toml");
    // KC-65: Watch tracked source trees so any edited `.rs`/`.toml` file forces `build.rs`
    // to recompute the `-dirty` suffix immediately without requiring `git add` or `git commit`.
    emit_rerun_tree(Path::new("src"));
    emit_rerun_tree(Path::new("../../crates"));

    let commit = std::env::var("KESTREL_BUILD_COMMIT")
        .ok()
        .map(|s| s.trim().chars().take(16).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let short = git_stdout(&["rev-parse", "--short=7", "HEAD"])
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            // KC-65: Check tracked files only (`--untracked-files=no`) so untracked files never
            // cause a clean checkout to report `-dirty`.
            let dirty = git_stdout(&["status", "--porcelain", "--untracked-files=no"])
                .is_some_and(|s| !s.is_empty());
            if dirty && short != "unknown" {
                format!("{short}-dirty")
            } else {
                short
            }
        });

    let mut features = Vec::new();
    let has_bench_group = std::env::var_os("CARGO_FEATURE_INSECURE_BENCH_GROUP").is_some();
    let has_plaintext_cli = std::env::var_os("CARGO_FEATURE_DEBUG_PLAINTEXT_CLI").is_some();
    let has_m3_dropper_ack = std::env::var_os("CARGO_FEATURE_BENCH_M3_DROPPER_ACK").is_some();
    let has_m3_dropper_ack_dm = std::env::var_os("CARGO_FEATURE_BENCH_M3_DROPPER_ACK_DM").is_some();
    if has_bench_group {
        features.push("insecure-bench-group");
    }
    if has_plaintext_cli {
        features.push("debug-plaintext-cli");
    }
    if has_m3_dropper_ack {
        features.push("bench-m3-dropper-ack");
    }
    if has_m3_dropper_ack_dm {
        features.push("bench-m3-dropper-ack-dm");
    }

    let flavour = if has_m3_dropper_ack || has_m3_dropper_ack_dm {
        "bench-m3-dropper"
    } else if has_bench_group || has_plaintext_cli {
        "bench-dev"
    } else {
        "prod"
    };
    let feat_str = if features.is_empty() {
        "default".to_string()
    } else {
        features.join(",")
    };

    println!("cargo:rustc-env=KESTREL_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=KESTREL_BUILD_FLAVOUR={flavour}");
    println!("cargo:rustc-env=KESTREL_BUILD_FEATURES={feat_str}");
}
