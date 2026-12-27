// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-trust `Noise_XX_25519_ChaChaPoly_BLAKE2s` host companion CLI (`RFC-0005 §2`).
//!
//! Connects to any Kestrel v1 hardware node over USB-Serial/UART, executes a full
//! 3-message `Noise_XX` handshake, displays the 6-digit out-of-band SAS pairing code,
//! bonds/authorizes the session, and exchanges AEAD-encrypted companion commands.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use kestrel_core::companion::{
    CompanionHandshakeV2, CompanionSession, COMPANION_V2_MSG1_LEN, COMPANION_V2_MSG3_LEN,
    COMPANION_V2_NONCE_LEN,
};
use kestrel_core::crypto::{blake2s_256, NodeIdentity};
use kestrel_core::ota::{
    encode_ota_manifest, sign_ota_manifest, verify_ota_image, verify_ota_manifest, OtaManifest,
    MAX_OTA_MANIFEST_LEN,
};
use kestrel_core::recovery_backup::KsrbKdfParams;
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_hal::CryptoRng;
use kestrel_hal_std::OsCryptoRng;
use kestrel_node::bridge::{BridgeError, OpaqueBridge, DEFAULT_BRIDGE_MAX_HOPS};
use zeroize::{Zeroize, Zeroizing};

mod v2b;

/// Encode bytes as lowercase hex string.
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Decode hex string into bytes.
fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let b = hex.trim().as_bytes();
    if b.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi = hex_nibble(*pair.first().ok_or_else(|| "eof".to_string())?)?;
        let lo = hex_nibble(*pair.get(1).ok_or_else(|| "eof".to_string())?)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{c:02x}")),
    }
}

/// Load an existing 32-byte host companion static X25519 private key without creating a new one.
fn load_existing_client_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut bytes = match fs::read(key_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "companion key not found at {}; pass --init to generate a new 0600 companion key",
                key_path.display()
            ));
        }
        Err(e) => {
            return Err(format!("read companion key {}: {e}", key_path.display()));
        }
    };
    if bytes.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        bytes.zeroize();
        return Ok(key);
    }
    bytes.zeroize();
    Err(format!(
        "corrupt companion key file at {} (expected 32 bytes)",
        key_path.display()
    ))
}

/// Format this host's own companion public key in both full 64-hex (for `bond-add` / `session-add`)
/// and exact 64-bit `XXXX-XXXX-XXXX-XXXX` modal form (`A6`, compromised-host verification).
fn format_own_key_report(pub_key: &[u8; 32], key_path: &Path) -> String {
    let grouped = v2b::format_key_fp_grouped(pub_key);
    let full_hex = encode_hex(pub_key);
    format!(
        "Key file: {}\nCompanion pubkey (64-hex): {full_hex}\nRadio modal KEY (64-bit):  {grouped}\n",
        key_path.display()
    )
}

/// Offline `key-id` subcommand: print this device's own companion public key in full 64-hex and
/// grouped `XXXX-XXXX-XXXX-XXXX` form so an owner can compare a radio's `ADD BONDED SLOT?` or
/// `ALLOW TEMP SESS?` modal directly against the device being added.
fn run_key_id_subcommand(
    global_key_path: Option<PathBuf>,
    tail: &[String],
) -> Result<String, String> {
    let mut init = false;
    let mut key_path = global_key_path;
    let mut i = 0usize;
    while let Some(arg) = tail.get(i) {
        match arg.as_str() {
            "--init" => {
                init = true;
                i += 1;
            }
            "--key" => {
                let p = tail.get(i + 1).ok_or_else(|| {
                    "usage: kestrel-cli [--key <path>] key-id [--init]".to_string()
                })?;
                key_path = Some(PathBuf::from(p));
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown argument for key-id: {other} (usage: kestrel-cli [--key <path>] key-id [--init])"
                ));
            }
        }
    }
    let resolved = match key_path {
        Some(p) => p,
        None => default_key_path()?,
    };
    let priv_key = if init {
        load_or_create_client_key(&resolved)?
    } else {
        load_existing_client_key(&resolved)?
    };
    let pub_key = kestrel_core::crypto::x25519_public(&priv_key)
        .map_err(|e| format!("invalid companion X25519 key: {e:?}"))?;
    Ok(format_own_key_report(&pub_key, &resolved))
}

/// Load or generate a persistent 32-byte host companion static X25519 private key (`KST-20`).
fn load_or_create_client_key(key_path: &PathBuf) -> Result<Zeroizing<[u8; 32]>, String> {
    if let Ok(mut bytes) = fs::read(key_path) {
        if bytes.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            bytes.zeroize();
            return Ok(key);
        }
        bytes.zeroize();
        return Err(format!(
            "corrupt companion key file at {} (expected 32 bytes)",
            key_path.display()
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut rng = OsCryptoRng;
    rng.fill_bytes(&mut *key)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create key dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(key_path)
            .map_err(|e| format!("failed to create client key: {e}"))?;
        f.write_all(&*key)
            .map_err(|e| format!("failed to persist client key: {e}"))?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        fs::write(key_path, &*key).map_err(|e| format!("failed to persist client key: {e}"))?;
    }
    Ok(key)
}

/// Companion known-radios static-key pin store (`KST-02`).
fn known_radios_path(key_path: &Path) -> PathBuf {
    key_path.with_file_name("known_radios.txt")
}

fn lookup_pinned_radio(store_path: &Path, port_key: &str) -> Result<Option<[u8; 32]>, String> {
    let Ok(contents) = fs::read_to_string(store_path) else {
        return Ok(None);
    };
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(p), Some(hex)) = (parts.next(), parts.next()) else {
            continue;
        };
        if p == port_key {
            let raw = decode_hex(hex)?;
            if raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                return Ok(Some(arr));
            }
        }
    }
    Ok(None)
}

fn save_pinned_radio(
    store_path: &Path,
    port_key: &str,
    static_pub: &[u8; 32],
) -> Result<(), String> {
    let mut kept = Vec::new();
    if let Ok(existing) = fs::read_to_string(store_path) {
        for line in existing.lines() {
            let first = line.split_whitespace().next().unwrap_or("");
            if !first.is_empty() && first != port_key {
                kept.push(line.to_string());
            }
        }
    }
    kept.push(format!("{port_key} {}", encode_hex(static_pub)));
    let body = format!("{}\n", kept.join("\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(store_path)
            .map_err(|e| format!("write known_radios: {e}"))?;
        f.write_all(body.as_bytes())
            .map_err(|e| format!("write known_radios: {e}"))?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        fs::write(store_path, body).map_err(|e| format!("write known_radios: {e}"))?;
    }
    Ok(())
}

/// Clear DTR and RTS modem control lines so CH343/CP2102 auto-reset bridges release MCU `EN`.
#[cfg(unix)]
fn clear_dtr_rts(file: &File) {
    use std::os::fd::AsRawFd;
    let bits: libc::c_int = libc::TIOCM_DTR | libc::TIOCM_RTS;
    // SAFETY: `file` is a valid open descriptor and `bits` is a valid stack `c_int` pointer
    // for the POSIX `TIOCMBIC` modem-bit clear ioctl.
    let _ = unsafe { libc::ioctl(file.as_raw_fd(), libc::TIOCMBIC, &bits) };
}

#[cfg(not(unix))]
fn clear_dtr_rts(_file: &File) {}

/// Configure a Linux/POSIX serial TTY for 115200 8N1 raw I/O without HUPCL reset toggle.
/// Uses a 5.0 s (`time 50`) VTIME read timeout so slow e-paper/flash operations cannot cause
/// spurious `read_ks_line` timeouts during Noise_XX companion handshakes.
fn configure_serial_port(port: &str) -> Result<(), String> {
    let status = Command::new("stty")
        .args([
            "-F", port, "115200", "cs8", "-cstopb", "-parenb", "raw", "-echo", "-hupcl", "min",
            "0", "time", "50",
        ])
        .status()
        .map_err(|e| format!("failed to invoke stty: {e}"))?;
    if !status.success() {
        return Err(format!("stty failed for {port}"));
    }
    Ok(())
}

/// Read lines until one begins with `@KS `, ignoring interleaved node RF log lines.
fn format_radio_key_grouped(pub_key: &[u8]) -> String {
    let mut fp8 = [0u8; 8];
    if let Some(src) = pub_key.get(..8) {
        fp8.copy_from_slice(src);
    }
    let grouped = kestrel_core::companion::format_key_bytes_4x4x4x4(&fp8);
    String::from_utf8_lossy(&grouped).into_owned()
}

fn normalize_expect_radio_hex(raw: &str) -> String {
    raw.trim()
        .bytes()
        .filter(|&b| b != b'-' && b != b' ')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

fn read_ks_line<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("serial read error: {e}"))?;
        if n == 0 {
            return Err("timeout waiting for @KS companion frame".to_string());
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@KS ") {
            return Ok(rest.to_string());
        }
    }
    Err("exceeded line limit waiting for @KS frame".to_string())
}

/// Parse a `@KS SASV2 <06d> <true|false> <32hex nonce_r>` payload into `(sas, authorized, reveal_nonce)`.
fn parse_sasv2_line(sas_line: &str) -> Result<(u32, bool, [u8; COMPANION_V2_NONCE_LEN]), String> {
    if sas_line == "ERR no_safe_confirm_hw" {
        return Err(
            "device disabled local USB pairing confirmation (no host-isolated physical button; e.g. Heltec Wireless Paper GPIO0 shares CP2102 DTR)"
                .to_string(),
        );
    }
    let sas_rest = sas_line
        .strip_prefix("SASV2 ")
        .ok_or_else(|| format!("expected SASV2, got: {sas_line}"))?;
    let mut parts = sas_rest.split_whitespace();
    let node_sas_str = parts
        .next()
        .ok_or_else(|| "missing SASV2 code".to_string())?;
    let auth_str = parts
        .next()
        .ok_or_else(|| "missing SASV2 auth flag".to_string())?;
    let reveal_hex = parts
        .next()
        .ok_or_else(|| "missing SASV2 reveal nonce".to_string())?;
    if parts.next().is_some() {
        return Err("unexpected trailing tokens in SASV2".to_string());
    }
    let remote_claims_auth = match auth_str {
        "true" => true,
        "false" => false,
        _ => return Err(format!("invalid SASV2 auth flag: {auth_str}")),
    };
    let reveal_bytes = decode_hex(reveal_hex)?;
    let reveal_nonce: [u8; COMPANION_V2_NONCE_LEN] = reveal_bytes.try_into().map_err(|_| {
        "invalid SASV2 reveal nonce length (expected 16 bytes / 32 hex)".to_string()
    })?;
    let node_sas = node_sas_str
        .parse::<u32>()
        .map_err(|_| "invalid SAS integer".to_string())?;
    Ok((node_sas, remote_claims_auth, reveal_nonce))
}

/// Perform full `Noise_XX` v2 commit-reveal handshake (`XX1V2 -> XX2V2 -> XX3V2 -> SASV2`) over
/// any paired reader/writer (`RFC-0005 §2.2`).
///
/// Security (`KST-02`, `G1–G9`):
/// - Initiator commits `nonce_c` inside `XX3V2` BEFORE seeing responder's `reveal_nonce`.
/// - `CompanionPendingReveal::verify_reveal` MUST succeed on BOTH first pairing and bonded
///   reconnects before any SAS is displayed or any transport session is created (`G4`).
/// - Legacy v1 radios replying `ERR unknown_op` fail closed with `firmware_too_old` (no downgrade).
/// - Never sends remote `@KS AUTH` self-authorization.
fn establish_noise_xx<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    client_s_priv: [u8; 32],
    pinned_radio_pub: Option<[u8; 32]>,
    trust_bonded: bool,
    expect_radio_prefix: Option<&str>,
) -> Result<(CompanionSession, bool), String> {
    let mut rng = OsCryptoRng;
    let mut e_priv = Zeroizing::new([0u8; 32]);
    let mut nonce_c = Zeroizing::new([0u8; COMPANION_V2_NONCE_LEN]);
    rng.fill_bytes(&mut *e_priv)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    rng.fill_bytes(&mut *nonce_c)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    if e_priv.iter().all(|&b| b == 0) || nonce_c.iter().all(|&b| b == 0) {
        return Err("OS CSPRNG fault".to_string());
    }

    let mut hs = CompanionHandshakeV2::new_initiator(client_s_priv, *e_priv, *nonce_c)
        .map_err(|e| format!("handshake init failed: {e:?}"))?;

    // 1. Send XX1V2 (machine step, zero user prompt)
    let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
    let m1_len = hs
        .write_msg1(&mut m1)
        .map_err(|e| format!("write_msg1 failed: {e:?}"))?;
    let m1_slice = m1.get(..m1_len).ok_or_else(|| "slice error".to_string())?;
    writeln!(writer, "@KS XX1V2 {}", encode_hex(m1_slice))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write XX1V2 failed: {e}"))?;

    // 2. Receive XX2V2 (carrying session-bound commitment `commit_r`)
    let xx2_line = read_ks_line(reader)?;
    if xx2_line == "ERR unknown_op" {
        return Err(
            "firmware_too_old: radio rejected XX1V2 (reflash radio for RFC-0005 §2.2 v2 commit-reveal)"
                .to_string(),
        );
    }
    let xx2_hex = xx2_line
        .strip_prefix("XX2V2 ")
        .ok_or_else(|| format!("expected XX2V2, got: {xx2_line}"))?;
    let xx2_bytes = decode_hex(xx2_hex)?;
    hs.read_msg2(&xx2_bytes)
        .map_err(|e| format!("read_msg2 failed: {e:?}"))?;

    // 3. Send XX3V2 (carrying encrypted `nonce_c`) and obtain opaque `CompanionPendingReveal`
    //    (compile-time `G4`: no SAS or transport session exists until `verify_reveal` succeeds).
    let mut m3 = [0u8; COMPANION_V2_MSG3_LEN];
    let (m3_len, pending) = hs
        .write_msg3(&mut m3)
        .map_err(|e| format!("write_msg3 failed: {e:?}"))?;
    let m3_slice = m3.get(..m3_len).ok_or_else(|| "slice error".to_string())?;
    writeln!(writer, "@KS XX3V2 {}", encode_hex(m3_slice))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write XX3V2 failed: {e}"))?;

    // 4. Receive `@KS SASV2 <06d> <true|false> <32hex nonce_r>` and verify commitment BEFORE
    //    displaying SAS or accepting a bonded reconnect (machine step within `T_XX2_XX3 = 10 s`).
    let sas_line = read_ks_line(reader)?;
    let (node_sas, remote_claims_auth, reveal_nonce) = parse_sasv2_line(&sas_line)?;
    let mut sess = pending.verify_reveal(reveal_nonce).map_err(|_| {
        "COMMITMENT VERIFICATION FAILED (possible SAS-grinding MitM; aborted with zero SAS displayed)"
            .to_string()
    })?;
    if node_sas != sess.sas_code() {
        return Err(format!(
            "SAS mismatch! client={:06} node={:06}",
            sess.sas_code(),
            node_sas
        ));
    }

    // Security (KST-02): enforce local radio static-key pinning and any explicit --expect-radio
    // fingerprint on EVERY handshake (never silently ignored outside --trust-bonded).
    let remote_pub = *sess.remote_static_pub();
    let remote_hex = encode_hex(&remote_pub);
    if let Some(prefix) = expect_radio_prefix {
        let norm = normalize_expect_radio_hex(prefix);
        if norm.len() < 16 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "--expect-radio must be at least 16 hex chars (8 bytes) read from the radio screen (KEY XXXX-XXXX-XXXX-XXXX)"
                    .to_string(),
            );
        }
        if !remote_hex.starts_with(&norm) {
            return Err(format!(
                "RADIO FINGERPRINT MISMATCH! --expect-radio={norm} does not match handshake key {remote_hex}"
            ));
        }
    }
    let pin_matches = match pinned_radio_pub {
        Some(expected) if expected == remote_pub => true,
        Some(expected) => {
            return Err(format!(
                "RADIO IDENTITY KEY CHANGED (possible MitM)! expected={}... got={}... (remove entry from known_radios.txt only if you factory-reset this radio)",
                encode_hex(&expected[..6]),
                encode_hex(&remote_pub[..6])
            ));
        }
        None => false,
    };

    if remote_claims_auth && pin_matches {
        sess.set_authorized(true);
        return Ok((sess, true));
    }

    if remote_claims_auth && pinned_radio_pub.is_none() {
        if trust_bonded && expect_radio_prefix.is_some() {
            sess.set_authorized(true);
            return Ok((sess, true));
        }
        return Err(
            "radio already trusts this client key (screen shows COMPANION LINK UP / KEY <16-hex>, so it will not prompt for pairing), but its static public key is not yet in known_radios.txt; read KEY from the device screen and re-run once with --trust-bonded --expect-radio <16-hex>"
                .to_string(),
        );
    }

    Ok((sess, false))
}

/// Send an encrypted command over an authorized `CompanionSession` and return decrypted response.
fn send_encrypted_cmd<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sess: &mut CompanionSession,
    cmd: &str,
) -> Result<String, String> {
    let mut ct = [0u8; kestrel_core::companion::COMPANION_MAX_FRAME_LEN];
    let ct_len = sess
        .encrypt_message(cmd.as_bytes(), &mut ct)
        .map_err(|e| format!("encrypt failed: {e:?}"))?;
    let ct_slice = ct.get(..ct_len).ok_or_else(|| "slice error".to_string())?;
    writeln!(writer, "@KS MSG {}", encode_hex(ct_slice))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write MSG failed: {e}"))?;

    let resp_line = read_ks_line(reader)?;
    let resp_hex = resp_line
        .strip_prefix("MSG ")
        .ok_or_else(|| format!("node error: {resp_line}"))?;
    let resp_ct = decode_hex(resp_hex)?;
    let mut pt = [0u8; kestrel_core::companion::COMPANION_MAX_FRAME_LEN];
    let pt_len = sess
        .decrypt_message(&resp_ct, &mut pt)
        .map_err(|e| format!("decrypt failed: {e:?}"))?;
    let pt_slice = pt.get(..pt_len).ok_or_else(|| "slice error".to_string())?;
    String::from_utf8(pt_slice.to_vec()).map_err(|_| "non-UTF8 companion reply".to_string())
}

fn run_interactive_chat<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sess: &mut CompanionSession,
) -> Result<(), String> {
    let st = send_encrypted_cmd(reader, writer, sess, "status")?;
    println!("[kestrel-chat] {st}");
    let peers = send_encrypted_cmd(reader, writer, sess, "peers")?;
    println!("[kestrel-chat] peers: {peers}");
    let tail = send_encrypted_cmd(reader, writer, sess, "tail")?;
    println!("[kestrel-chat] recent: {tail}");
    println!(
        "[kestrel-chat] commands: <text> | /region <us915|eu868|eu868_1|au915|bench> | /dm <16hex> <text> | /pair <16hex> | /open <text> | /urgent <text> | /sos [test] | /sos-abort | /sos-cancel | /sos-drop | /open-status | /open-silence | /peers | /tail | /status | /beacon | /quit"
    );

    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        print!("kestrel> ");
        let _ = io::stdout().flush();
        line.clear();
        let n = stdin
            .read_line(&mut line)
            .map_err(|e| format!("stdin read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "/quit" || trimmed == "/exit" {
            break;
        }
        let cmd = if trimmed == "/status" {
            "status".to_string()
        } else if trimmed == "/open-status" {
            "open_status".to_string()
        } else if trimmed == "/open-silence" {
            "open_silence".to_string()
        } else if trimmed == "/sos" {
            "sos_arm".to_string()
        } else if trimmed == "/sos test" || trimmed == "/sos-test" {
            "sos_arm test".to_string()
        } else if trimmed == "/sos-abort" {
            "sos_abort".to_string()
        } else if trimmed == "/sos-cancel" {
            "sos_cancel".to_string()
        } else if trimmed == "/sos-drop" {
            "sos_drop_responder".to_string()
        } else if let Some(rest) = trimmed.strip_prefix("/open ") {
            format!("open_tx {}", rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/urgent ") {
            format!("open_urgent {}", rest.trim())
        } else if trimmed == "/peers" {
            "peers".to_string()
        } else if trimmed == "/tail" {
            "tail".to_string()
        } else if trimmed == "/beacon" {
            "beacon".to_string()
        } else if let Some(rest) = trimmed.strip_prefix("/region ") {
            format!("region {}", rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/pair ") {
            format!("dm_init {}", rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/pin ") {
            format!("pin {}", rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/dm ") {
            format!("dm {}", rest.trim())
        } else {
            format!("group {trimmed}")
        };
        let reply = send_encrypted_cmd(reader, writer, sess, &cmd)?;
        println!("[node] {reply}");
    }
    Ok(())
}

fn build_ota_check_cmd(rest: &[String]) -> Result<String, String> {
    let usage = || {
        "usage: --port <dev> ota-check <pub_hex_64> <board_id_u32> <min_sec_ver_u32> <manifest_path>"
            .to_string()
    };
    let pub_hex = rest.first().ok_or_else(usage)?;
    let board_arg = rest.get(1).ok_or_else(usage)?;
    let min_sec_arg = rest.get(2).ok_or_else(usage)?;
    let man_path = rest.get(3).ok_or_else(usage)?;
    let pk = decode_hex(pub_hex)?;
    if pk.len() != 32 {
        return Err("public key hex must decode to 32 bytes".to_string());
    }
    let board_id = parse_u32_auto(board_arg)?;
    let min_sec = parse_u32_auto(min_sec_arg)?;
    let raw_man = fs::read(man_path).map_err(|e| format!("read manifest {man_path}: {e}"))?;
    if raw_man.len() > MAX_OTA_MANIFEST_LEN + 64 {
        return Err("manifest exceeds MAX_OTA_MANIFEST_LEN + 64".to_string());
    }
    Ok(format!(
        "ota_check {} 0x{:08x} {} {}",
        encode_hex(&pk),
        board_id,
        min_sec,
        encode_hex(&raw_man)
    ))
}

fn default_key_path() -> Result<PathBuf, String> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("kestrel/companion_key.bin"));
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".config/kestrel/companion_key.bin"));
        }
    }
    Err(
        "HOME/XDG_CONFIG_HOME not set; pass --key <path> explicitly (refusing /tmp fallback)"
            .to_string(),
    )
}

fn print_usage() {
    eprintln!(
        "Kestrel v1 Companion CLI & Web Console\n\n\
         Usage:\n  \
           kestrel-cli web [--host 127.0.0.1] [--port 8765]\n  \
           kestrel-cli ports\n  \
           kestrel-cli [--key <path>] key-id [--init]\n  \
           kestrel-cli --port <serial_dev> [--key <path>] [--yes] [--trust-bonded] [--expect-radio <16hex>] <enroll [--no-recovery] [--accept-existing] [--backup-out <path.ksrb>] | recover [--backup <path.ksrb>] [--no-rotate] [--backup-out <path.ksrb>] | session <status|chat|cmd <args...>> | pair | status | chat | cmd <args...> | ble-id | bond-list | bond-add <64hex> [label] | bond-revoke <slot_id> | session-add <64hex> | companion-lock | recovery-rotate [--backup-out <path.ksrb>] | recovery-clear | wipe | unpair | ble-bridge [on|off|status] | ble-bridge-allow [list|add <16hex>|del <16hex>|clear] | ble-uplink [on <16hex>|off|status] | mesh [auto|<8hex>|status] | ota-check <pub_hex_64> <board_id> <min_sec_ver> <manifest>>\n  \
           kestrel-cli recovery-verify-backup <path.ksrb>\n  \
           kestrel-cli bridge <port_a> <port_b> [duration_secs]\n  \
           kestrel-cli monitor [--duration <secs>] <port1> [port2 ...]\n  \
           kestrel-cli ota-keygen <seed_out_path>\n  \
           kestrel-cli ota-sign <seed_path> <board_id_u32> <fw_version> <sec_ver_u32> <image_path> <manifest_out>\n  \
           kestrel-cli ota-verify <pub_hex_64> <board_id_u32> <min_sec_ver_u32> <manifest_path> <image_path>"
    );
}

fn run_list_ports() {
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir("/dev/serial/by-id") {
        let mut items: Vec<(String, String)> = entries
            .flatten()
            .map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let target = std::fs::canonicalize(e.path()).ok().map_or_else(
                    || e.path().display().to_string(),
                    |p| p.display().to_string(),
                );
                (target, name)
            })
            .collect();
        items.sort();
        for (target, name) in items {
            println!("{target}  ({name})");
            found = true;
        }
    }
    if !found {
        if let Ok(entries) = std::fs::read_dir("/dev") {
            let mut devs: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| {
                    n.starts_with("ttyACM") || n.starts_with("ttyUSB") || n.starts_with("cu.usb")
                })
                .map(|n| format!("/dev/{n}"))
                .collect();
            devs.sort();
            for d in devs {
                println!("{d}");
                found = true;
            }
        }
    }
    if !found {
        println!("No USB serial devices detected. Connect a Kestrel board over USB and retry.");
    }
}

fn configure_serial_port_fast(port: &str) -> Result<(), String> {
    let status = Command::new("stty")
        .args([
            "-F", port, "115200", "cs8", "-cstopb", "-parenb", "raw", "-echo", "-hupcl", "min",
            "0", "time", "0",
        ])
        .status()
        .map_err(|e| format!("failed to invoke stty: {e}"))?;
    if !status.success() {
        return Err(format!("stty failed for {port}"));
    }
    Ok(())
}

/// Pure zero-knowledge opaque bridge relay transform between two islands (`RFC-0005 §5`).
fn bridge_relay_frame(
    src_bridge: &mut OpaqueBridge<64>,
    dst_bridge: &mut OpaqueBridge<64>,
    raw_frame: &[u8],
    now_ms: u64,
    out: &mut [u8; LORA_MAX_FRAME_LEN],
) -> Result<usize, BridgeError> {
    src_bridge.prepare_uplink(raw_frame)?;
    dst_bridge.prepare_downlink(raw_frame, now_ms, out)
}

const MAX_SERIAL_ACC_BYTES: usize = 16 * 1024;

fn poll_serial_lines(file: &mut File, acc: &mut String, lines_out: &mut Vec<String>) {
    let mut tmp = [0u8; 512];
    if let Ok(n) = file.read(&mut tmp) {
        if n > 0 {
            if let Some(chunk) = tmp.get(..n) {
                if acc.len().saturating_add(n) > MAX_SERIAL_ACC_BYTES {
                    acc.clear();
                }
                acc.push_str(&String::from_utf8_lossy(chunk));
                while let Some(pos) = acc.find('\n') {
                    let line = acc.get(..pos).unwrap_or("").trim().to_string();
                    acc.drain(..=pos);
                    if !line.is_empty() {
                        lines_out.push(line);
                    }
                }
            }
        }
    }
}

fn forward_bridge_lines(
    label: &str,
    lines: &[String],
    src_br: &mut OpaqueBridge<64>,
    dst_br: &mut OpaqueBridge<64>,
    dst_file: &mut File,
    now_ms: u64,
) -> (u64, u64) {
    let mut forwarded = 0u64;
    let mut dropped = 0u64;
    for line in lines {
        if let Some(hex) = line.strip_prefix("@KS BR_UP ") {
            if let Ok(raw) = decode_hex(hex) {
                let mut dl = [0u8; LORA_MAX_FRAME_LEN];
                match bridge_relay_frame(src_br, dst_br, &raw, now_ms, &mut dl) {
                    Ok(n) => {
                        if let Some(f) = dl.get(..n) {
                            let _ = writeln!(dst_file, "@KS BR_DN {}", encode_hex(f))
                                .and_then(|()| dst_file.flush());
                            forwarded += 1;
                            println!(
                                "[kestrel-bridge] {label} forwarded len={n} hop_limit={} flags=0x{:02x}",
                                f.first().copied().unwrap_or(0),
                                f.get(1).copied().unwrap_or(0)
                            );
                        }
                    }
                    Err(e) => {
                        dropped += 1;
                        println!("[kestrel-bridge] {label} dropped err={e:?}");
                    }
                }
            }
        }
    }
    (forwarded, dropped)
}

fn run_bridge_daemon(rest: &[String]) -> Result<(), String> {
    let usage = || "usage: kestrel-cli bridge <port_a> <port_b> [duration_secs]".to_string();
    let port_a = rest.first().ok_or_else(usage)?;
    let port_b = rest.get(1).ok_or_else(usage)?;
    let max_secs: Option<u64> = match rest.get(2) {
        Some(s) => Some(
            s.parse::<u64>()
                .map_err(|_| "invalid duration_secs".to_string())?,
        ),
        None => None,
    };

    let mut fa = OpenOptions::new()
        .read(true)
        .write(true)
        .open(port_a)
        .map_err(|e| format!("open {port_a}: {e}"))?;
    configure_serial_port_fast(port_a)?;
    clear_dtr_rts(&fa);

    let mut fb = OpenOptions::new()
        .read(true)
        .write(true)
        .open(port_b)
        .map_err(|e| format!("open {port_b}: {e}"))?;
    configure_serial_port_fast(port_b)?;
    clear_dtr_rts(&fb);

    let _ = write!(fa, "\r\nbridge on\r\n").and_then(|()| fa.flush());
    let _ = write!(fb, "\r\nbridge on\r\n").and_then(|()| fb.flush());
    println!(
        "[kestrel-bridge] UP (zero-knowledge RFC-0005 §5) | A={port_a} <-> B={port_b} | max_hops={DEFAULT_BRIDGE_MAX_HOPS}"
    );

    let mut br_a = OpaqueBridge::<64>::new(DEFAULT_BRIDGE_MAX_HOPS, 64, 10_000);
    let mut br_b = OpaqueBridge::<64>::new(DEFAULT_BRIDGE_MAX_HOPS, 64, 10_000);
    let mut acc_a = String::new();
    let mut acc_b = String::new();
    let mut lines_a = Vec::new();
    let mut lines_b = Vec::new();
    let start = Instant::now();
    let mut a_to_b: u64 = 0;
    let mut b_to_a: u64 = 0;
    let mut dropped: u64 = 0;

    loop {
        if let Some(limit) = max_secs {
            if start.elapsed() >= Duration::from_secs(limit) {
                break;
            }
        }
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        lines_a.clear();
        lines_b.clear();
        poll_serial_lines(&mut fa, &mut acc_a, &mut lines_a);
        poll_serial_lines(&mut fb, &mut acc_b, &mut lines_b);
        let (sent_ab, drop_ab) =
            forward_bridge_lines("A->B", &lines_a, &mut br_a, &mut br_b, &mut fb, now_ms);
        let (sent_ba, drop_ba) =
            forward_bridge_lines("B->A", &lines_b, &mut br_b, &mut br_a, &mut fa, now_ms);
        a_to_b += sent_ab;
        b_to_a += sent_ba;
        dropped += drop_ab + drop_ba;
        std::thread::sleep(Duration::from_millis(15));
    }

    let _ = write!(fa, "bridge off\r\n").and_then(|()| fa.flush());
    let _ = write!(fb, "bridge off\r\n").and_then(|()| fb.flush());
    println!("[kestrel-bridge] summary a_to_b={a_to_b} b_to_a={b_to_a} dropped={dropped}");
    Ok(())
}

#[derive(Default)]
struct NodeMonitorState {
    label: String,
    node_id: String,
    role: String,
    region: String,
    tx_ok: String,
    epoch: String,
    peers: String,
    admins: String,
    last_rssi: String,
    last_snr: String,
    last_sas: String,
    events: u64,
}

fn extract_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for tok in line.split_whitespace() {
        if let Some(val) = tok.strip_prefix(key) {
            return Some(val);
        }
    }
    None
}

fn parse_monitor_line(st: &mut NodeMonitorState, line: &str) -> bool {
    if !line.contains("[KESTREL") {
        return false;
    }
    if line.contains("[KESTREL BOOT]") {
        if let Some(v) = extract_kv(line, "board=") {
            st.label = v.to_string();
        }
        if let Some(v) = extract_kv(line, "node_id=") {
            st.node_id = v.to_string();
        }
        if let Some(v) = extract_kv(line, "role=") {
            st.role = v.to_string();
        }
        if let Some(v) = extract_kv(line, "epoch=") {
            st.epoch = v.to_string();
        }
        if let Some(v) = extract_kv(line, "peers=") {
            st.peers = v.to_string();
        }
        if let Some(v) = extract_kv(line, "admins=") {
            st.admins = v.to_string();
        }
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with("[KESTREL BOOT]")
        || trimmed.starts_with("[KESTREL REGION]")
        || trimmed.starts_with("[KESTREL STATUS]")
    {
        if let Some(v) = extract_kv(line, "region=") {
            st.region = v.to_string();
        }
        if let Some(v) = extract_kv(line, "tx_ok=") {
            st.tx_ok = v.to_string();
        }
    }
    if let Some(v) = extract_kv(line, "rssi=") {
        st.last_rssi = v.to_string();
    }
    if let Some(v) = extract_kv(line, "snr=") {
        st.last_snr = v.to_string();
    }
    if let Some(v) = extract_kv(line, "sas=") {
        st.last_sas = v.to_string();
    }
    st.events += 1;
    true
}

fn run_monitor(rest: &[String]) -> Result<(), String> {
    let mut duration_secs: Option<u64> = None;
    let mut ports = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = rest.get(i) {
        if arg == "--duration" {
            let val = rest
                .get(i + 1)
                .ok_or_else(|| "missing value for --duration".to_string())?;
            duration_secs = Some(
                val.parse::<u64>()
                    .map_err(|_| "invalid --duration seconds".to_string())?,
            );
            i += 2;
        } else {
            ports.push(arg.clone());
            i += 1;
        }
    }
    if ports.is_empty() {
        return Err(
            "usage: kestrel-cli monitor [--duration <secs>] <port1> [port2 ...]".to_string(),
        );
    }

    let mut nodes: Vec<(File, String, NodeMonitorState)> = Vec::with_capacity(ports.len());
    for p in &ports {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(p)
            .map_err(|e| format!("open {p}: {e}"))?;
        configure_serial_port_fast(p)?;
        clear_dtr_rts(&f);
        let short = p.rsplit('/').next().unwrap_or(p).to_string();
        nodes.push((
            f,
            String::new(),
            NodeMonitorState {
                label: short,
                ..NodeMonitorState::default()
            },
        ));
    }

    println!("[kestrel-monitor] watching {} node(s)...", nodes.len());
    let start = Instant::now();
    let mut info_queried = false;
    let mut lines = Vec::new();

    loop {
        if let Some(limit) = duration_secs {
            if start.elapsed() >= Duration::from_secs(limit) {
                break;
            }
        }
        if !info_queried && start.elapsed() >= Duration::from_millis(1800) {
            for (f, _, _) in &mut nodes {
                let _ = write!(f, "info\r\n").and_then(|()| f.flush());
            }
            info_queried = true;
        }
        for (f, acc, st) in &mut nodes {
            lines.clear();
            poll_serial_lines(f, acc, &mut lines);
            for line in &lines {
                if parse_monitor_line(st, line) {
                    println!("[{}] {}", st.label, line);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    print_monitor_summary(&nodes);
    Ok(())
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn print_monitor_summary(nodes: &[(File, String, NodeMonitorState)]) {
    println!("\n=== KESTREL MESH MONITOR SUMMARY ===");
    println!(
        "{:<14} {:<16} {:<8} {:<14} {:<5} {:<4} {:<5} {:<6} {:<6} {:<6} {:<6}",
        "BOARD",
        "NODE_ID",
        "ROLE",
        "REGION",
        "TX_OK",
        "EP",
        "PEERS",
        "ADMINS",
        "RSSI",
        "SNR",
        "EVENTS"
    );
    for (_, _, st) in nodes {
        println!(
            "{:<14} {:<16} {:<8} {:<14} {:<5} {:<4} {:<5} {:<6} {:<6} {:<6} {:<6}",
            st.label,
            or_dash(&st.node_id),
            or_dash(&st.role),
            or_dash(&st.region),
            or_dash(&st.tx_ok),
            or_dash(&st.epoch),
            or_dash(&st.peers),
            or_dash(&st.admins),
            or_dash(&st.last_rssi),
            or_dash(&st.last_snr),
            st.events
        );
    }
}

fn run_ota_subcommand(subcmd: &str, rest: &[String]) -> Result<(), String> {
    match subcmd {
        "ota-keygen" => ota_keygen(rest),
        "ota-sign" => ota_sign(rest),
        "ota-verify" => ota_verify(rest),
        _ => Err(format!("unknown OTA command: {subcmd}")),
    }
}

fn ota_keygen(rest: &[String]) -> Result<(), String> {
    let out_path = rest
        .first()
        .ok_or_else(|| "usage: ota-keygen <seed_out_path>".to_string())?;
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut rng = OsCryptoRng;
    rng.fill_bytes(&mut *seed)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    let id =
        NodeIdentity::from_seeds(*seed, [0x4B; 32]).map_err(|e| format!("keygen failed: {e:?}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(out_path)
            .map_err(|e| format!("write {out_path}: {e}"))?;
        f.write_all(&*seed)
            .map_err(|e| format!("write {out_path}: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(out_path, &*seed).map_err(|e| format!("write {out_path}: {e}"))?;
    }
    println!(
        "[kestrel-cli] OTA Ed25519 release seed saved to {out_path}\n[kestrel-cli] pinned_ed25519_pub={}",
        encode_hex(id.ed_pub())
    );
    Ok(())
}

fn ota_sign(rest: &[String]) -> Result<(), String> {
    let usage = || {
        "usage: ota-sign <seed_path> <board_id> <fw_version> <sec_ver> <image> <manifest_out>"
            .to_string()
    };
    let seed_path = rest.first().ok_or_else(usage)?;
    let board_arg = rest.get(1).ok_or_else(usage)?;
    let fw_ver = rest.get(2).ok_or_else(usage)?.as_str();
    let sec_arg = rest.get(3).ok_or_else(usage)?;
    let image_path = rest.get(4).ok_or_else(usage)?;
    let out_path = rest.get(5).ok_or_else(usage)?;

    let mut seed_bytes = fs::read(seed_path).map_err(|e| format!("read seed {seed_path}: {e}"))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    if seed_bytes.len() != 32 {
        seed_bytes.zeroize();
        return Err("OTA seed file must be exactly 32 bytes".to_string());
    }
    seed.copy_from_slice(&seed_bytes);
    seed_bytes.zeroize();
    let board_id = parse_u32_auto(board_arg)?;
    let sec_ver = parse_u32_auto(sec_arg)?;
    let image = fs::read(image_path).map_err(|e| format!("read image {image_path}: {e}"))?;
    let image_size =
        u32::try_from(image.len()).map_err(|_| "firmware image exceeds u32 length".to_string())?;
    let digest = blake2s_256(&image);

    let authority =
        NodeIdentity::from_seeds(*seed, [0x4B; 32]).map_err(|e| format!("invalid seed: {e:?}"))?;
    let manifest = OtaManifest {
        target_board_id: board_id,
        firmware_version: fw_ver,
        security_version: sec_ver,
        image_size,
        image_blake2s_256: digest,
    };
    let mut cbor = [0u8; MAX_OTA_MANIFEST_LEN];
    let cbor_len =
        encode_ota_manifest(&manifest, &mut cbor).map_err(|e| format!("encode manifest: {e:?}"))?;
    let mut envelope = [0u8; MAX_OTA_MANIFEST_LEN + 64];
    let env_len = sign_ota_manifest(
        &authority,
        cbor.get(..cbor_len).unwrap_or(&[]),
        &mut envelope,
    )
    .map_err(|e| format!("sign manifest: {e:?}"))?;
    fs::write(out_path, envelope.get(..env_len).unwrap_or(&[]))
        .map_err(|e| format!("write manifest {out_path}: {e}"))?;
    println!(
        "[kestrel-cli] signed OTA manifest ({env_len} B) -> {out_path} | board=0x{board_id:08x} ver={fw_ver} sec_ver={sec_ver} size={image_size} blake2s={}",
        encode_hex(&digest)
    );
    Ok(())
}

fn ota_verify(rest: &[String]) -> Result<(), String> {
    let usage =
        || "usage: ota-verify <pub_hex_64> <board_id> <min_sec_ver> <manifest> <image>".to_string();
    let pk_hex = rest.first().ok_or_else(usage)?;
    let board_arg = rest.get(1).ok_or_else(usage)?;
    let min_sec_arg = rest.get(2).ok_or_else(usage)?;
    let man_path = rest.get(3).ok_or_else(usage)?;
    let img_path = rest.get(4).ok_or_else(usage)?;

    let pk_vec = decode_hex(pk_hex)?;
    let pk: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| "public key hex must decode to 32 bytes".to_string())?;
    let board_id = parse_u32_auto(board_arg)?;
    let min_sec_ver = parse_u32_auto(min_sec_arg)?;
    let signed = fs::read(man_path).map_err(|e| format!("read manifest: {e}"))?;
    let image = fs::read(img_path).map_err(|e| format!("read image: {e}"))?;
    let m = verify_ota_manifest(&signed, &[pk], board_id, min_sec_ver)
        .map_err(|e| format!("manifest verification failed: {e:?}"))?;
    verify_ota_image(&m, &image).map_err(|e| format!("image digest failed: {e:?}"))?;
    println!(
        "[kestrel-cli] OTA VERIFIED OK | board=0x{:08x} ver={} sec_ver={} size={}",
        m.target_board_id, m.firmware_version, m.security_version, m.image_size
    );
    Ok(())
}

fn parse_u32_auto(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u32 '{s}': {e}"))
    } else {
        s.parse::<u32>()
            .map_err(|e| format!("invalid u32 '{s}': {e}"))
    }
}

fn connect_with_boot_retry<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    client_key: [u8; 32],
    pinned_radio_pub: Option<[u8; 32]>,
    trust_bonded: bool,
    expect_radio_prefix: Option<&str>,
) -> Result<(CompanionSession, bool), String> {
    match establish_noise_xx(
        reader,
        writer,
        client_key,
        pinned_radio_pub,
        trust_bonded,
        expect_radio_prefix,
    ) {
        Ok(res) => return Ok(res),
        Err(e)
            if e.starts_with("RADIO IDENTITY KEY CHANGED")
                || e.starts_with("RADIO FINGERPRINT MISMATCH")
                || e.starts_with("COMMITMENT VERIFICATION FAILED")
                || e.starts_with("SAS mismatch!")
                || e.starts_with("firmware_too_old:")
                || e.starts_with("--expect-radio")
                || e.starts_with("radio already trusts this client key")
                || e.starts_with("device disabled local USB pairing confirmation") =>
        {
            return Err(e);
        }
        Err(_) => {}
    }
    // USB-UART bridges (e.g. CH343 on T-Display-P4) pulse DTR/RTS on open;
    // allow MCU boot (~1.4s), drain boot output, and retry Noise_XX handshake once.
    std::thread::sleep(std::time::Duration::from_millis(1400));
    let mut drain = String::new();
    while reader.read_line(&mut drain).unwrap_or(0) > 0 {
        drain.clear();
    }
    write!(writer, "\r\n").and_then(|()| writer.flush()).ok();
    establish_noise_xx(
        reader,
        writer,
        client_key,
        pinned_radio_pub,
        trust_bonded,
        expect_radio_prefix,
    )
}

/// Phase 2 of two-phase pairing: after pinning the radio's static key locally, send `@KS PINNED`
/// so the radio persists the bond to KENC flash. Accepts `@KS PIN_OK` (new two-phase firmware) or
/// `@KS ERR unknown_op` (legacy single-phase firmware that already persisted on `AUTH_OK`).
fn send_pinned_commit<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> Result<(), String> {
    writeln!(writer, "@KS PINNED")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write PINNED failed: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp)
                if resp == "PIN_OK"
                    || resp == "PIN_OK persisted=true"
                    || resp.starts_with("PIN_OK slot=") =>
            {
                return Ok(())
            }
            Ok(resp) if resp.starts_with("PIN_OK ") => {
                return Err(format!(
                    "device did not persist pairing bond to flash ({resp}); bond will be lost on reboot"
                ));
            }
            Ok(resp) if resp == "ERR unknown_op" => return Ok(()),
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(format!("pairing commit rejected by device: {resp}"));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {}
            Err(e) => return Err(e),
        }
    }
    Err("timed out waiting for device @KS PIN_OK after pinning".to_string())
}

fn await_physical_pairing<R: BufRead>(
    reader: &mut R,
    sess: &mut CompanionSession,
) -> Result<(), String> {
    const PAIRING_WAIT_SECS: u64 = 100;
    let key16 = format_radio_key_grouped(sess.remote_static_pub());
    let sas_bytes = kestrel_core::companion::format_sas_3x3(sess.sas_code());
    let sas_str = String::from_utf8_lossy(&sas_bytes);
    println!(
        "[kestrel-cli] Verify BOTH 6-digit SAS {sas_str} AND KEY {key16} match the device screen, then confirm physically on the radio (device window: 90 s)...",
    );
    let _ = io::stdout().flush();
    let deadline = Instant::now() + Duration::from_secs(PAIRING_WAIT_SECS);
    let mut last_announced_bucket = PAIRING_WAIT_SECS / 10;
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp) if resp == "AUTH_OK" => {
                sess.set_authorized(true);
                return Ok(());
            }
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(format!("pairing rejected by device: {resp}"));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {
                let rem = deadline.saturating_duration_since(Instant::now()).as_secs();
                let bucket = rem / 10;
                if rem > 0 && bucket < last_announced_bucket {
                    last_announced_bucket = bucket;
                    println!(
                        "[kestrel-cli] Waiting for physical SAS {sas_str} / KEY {key16} confirmation (~{rem} s remaining)...",
                    );
                    let _ = io::stdout().flush();
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err("timed out waiting for physical on-device SAS confirmation".to_string())
}

const WEB_INDEX_HTML: &str = include_str!("../../../web/index.html");
const WEB_STYLES_CSS: &str = include_str!("../../../web/styles.css");
const WEB_PROTO_JS: &str = include_str!("../../../web/kestrel-proto.js");
const WEB_APP_JS: &str = include_str!("../../../web/app.js");

fn web_asset_for_path(path: &str) -> Option<(&'static str, &'static str)> {
    let clean = path.split('?').next().unwrap_or("/");
    match clean {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", WEB_INDEX_HTML)),
        "/styles.css" => Some(("text/css; charset=utf-8", WEB_STYLES_CSS)),
        "/kestrel-proto.js" => Some(("application/javascript; charset=utf-8", WEB_PROTO_JS)),
        "/app.js" => Some(("application/javascript; charset=utf-8", WEB_APP_JS)),
        _ => None,
    }
}

const WEB_SECURITY_HEADERS: &str = "\
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'\r\n\
X-Frame-Options: DENY\r\n\
X-Content-Type-Options: nosniff\r\n\
Referrer-Policy: no-referrer\r\n";

fn is_allowed_host_header(host: &str, bind: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let p = port.to_string();
    let allowed_loopback =
        h == format!("127.0.0.1:{p}") || h == format!("localhost:{p}") || h == format!("[::1]:{p}");
    let allowed_bind = h == format!("{}:{p}", bind.to_ascii_lowercase());
    let allowed_port80 = port == 80 && (h == "127.0.0.1" || h == "localhost" || h == "[::1]");
    allowed_loopback || allowed_bind || allowed_port80
}

fn run_web_server(args: &[String]) -> Result<(), String> {
    let mut bind = "127.0.0.1".to_string();
    let mut port: u16 = 8765;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--bind" | "--host" => {
                if let Some(v) = args.get(i + 1) {
                    bind.clone_from(v);
                }
                i += 2;
            }
            "--port" => {
                if let Some(v) = args.get(i + 1) {
                    port = v.parse::<u16>().map_err(|_| format!("invalid port: {v}"))?;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    let addr = format!("{bind}:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    println!(
        "[kestrel-cli] Kestrel Console SPA listening at http://{addr} (Web Serial + Web Bluetooth KS-BLE-1)"
    );
    for stream_res in listener.incoming() {
        let Ok(mut stream) = stream_res else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut req_buf = [0u8; 4096];
        let n = stream.read(&mut req_buf).unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
        let mut lines = req_str.lines();
        let req_line = lines.next().unwrap_or("");
        let mut req_parts = req_line.split_whitespace();
        let method = req_parts.next().unwrap_or("");
        let req_path = req_parts.next().unwrap_or("/");

        // Security (KST-20): enforce GET/HEAD only.
        if method != "GET" && method != "HEAD" {
            let body = "405 Method Not Allowed\n";
            let header = format!(
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n{WEB_SECURITY_HEADERS}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
            continue;
        }

        // Security (KST-20): reject DNS-rebinding Host headers.
        let host_hdr = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then_some(v.trim())
            })
            .unwrap_or("");
        if !is_allowed_host_header(host_hdr, &bind, port) {
            let body = "403 Forbidden (invalid Host header)\n";
            let header = format!(
                "HTTP/1.1 403 Forbidden\r\n{WEB_SECURITY_HEADERS}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if method != "HEAD" {
                let _ = stream.write_all(body.as_bytes());
            }
            let _ = stream.flush();
            continue;
        }

        if let Some((ctype, body)) = web_asset_for_path(req_path) {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{WEB_SECURITY_HEADERS}Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if method != "HEAD" {
                let _ = stream.write_all(body.as_bytes());
            }
        } else {
            let not_found = "404 Not Found\n";
            let header = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n{WEB_SECURITY_HEADERS}Content-Length: {}\r\nConnection: close\r\n\r\n",
                not_found.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if method != "HEAD" {
                let _ = stream.write_all(not_found.as_bytes());
            }
        }
        let _ = stream.flush();
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut port: Option<String> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut trust_bonded = false;
    let mut expect_radio: Option<String> = None;
    let mut idx = 0usize;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--port" => {
                port = args.get(idx + 1).cloned();
                idx += 2;
            }
            "--key" => {
                if let Some(p) = args.get(idx + 1) {
                    key_path = Some(PathBuf::from(p));
                }
                idx += 2;
            }
            "--yes" => {
                // Retained for CLI flag compatibility; pairing still requires physical on-device approval (KST-02).
                idx += 1;
            }
            "--trust-bonded" => {
                trust_bonded = true;
                idx += 1;
            }
            "--expect-radio" => {
                expect_radio = args.get(idx + 1).cloned();
                idx += 2;
            }
            _ => break,
        }
    }

    if trust_bonded && expect_radio.is_none() {
        return Err(
            "--trust-bonded requires --expect-radio <16-hex> (at least 16 hex chars read from the radio screen KEY line)"
                .to_string(),
        );
    }

    if let Some(first) = args.get(idx).map(String::as_str) {
        let tail = args.get(idx + 1..).unwrap_or(&[]);
        match first {
            "-h" | "--help" | "help" => {
                print_usage();
                return Ok(());
            }
            "ports" => {
                run_list_ports();
                return Ok(());
            }
            "key-id" => {
                let report = run_key_id_subcommand(key_path, tail)?;
                print!("{report}");
                return Ok(());
            }
            "bridge" => return run_bridge_daemon(tail),
            "monitor" => return run_monitor(tail),
            "web" => return run_web_server(tail),
            "ota-keygen" | "ota-sign" | "ota-verify" => return run_ota_subcommand(first, tail),
            "recovery-verify-backup" => return v2b::run_verify_backup_offline(tail),
            _ => {}
        }
    }

    let Some(port_path) = port else {
        print_usage();
        return Err("missing --port".to_string());
    };
    let Some(subcmd) = args.get(idx).map(String::as_str) else {
        print_usage();
        return Err("missing command".to_string());
    };
    let sub_args = args.get(idx + 1..).unwrap_or(&[]);

    // Parse optional subcommand flags (`--no-recovery`, `--accept-existing`, `--backup <p>`, `--backup-out <p>`, `--no-rotate`).
    let mut no_recovery = false;
    let mut accept_existing = false;
    let mut no_rotate = false;
    let mut backup_in: Option<PathBuf> = None;
    let mut backup_out: Option<PathBuf> = None;
    let mut pos_args: Vec<String> = Vec::new();
    let mut si = 0usize;
    while let Some(a) = sub_args.get(si) {
        match a.as_str() {
            "--no-recovery" if subcmd == "enroll" => {
                no_recovery = true;
                si += 1;
            }
            "--accept-existing" if subcmd == "enroll" => {
                accept_existing = true;
                si += 1;
            }
            "--no-rotate" if subcmd == "recover" => {
                no_rotate = true;
                si += 1;
            }
            "--backup" if subcmd == "recover" => {
                let p = sub_args
                    .get(si + 1)
                    .ok_or_else(|| "missing path for --backup".to_string())?;
                backup_in = Some(PathBuf::from(p));
                si += 2;
            }
            "--backup-out" if matches!(subcmd, "enroll" | "recover" | "recovery-rotate") => {
                let p = sub_args
                    .get(si + 1)
                    .ok_or_else(|| "missing path for --backup-out".to_string())?;
                backup_out = Some(PathBuf::from(p));
                si += 2;
            }
            _ => {
                pos_args.push(a.clone());
                si += 1;
            }
        }
    }

    // Collect recovery secret BEFORE opening serial / sending `@KS RECOVER_INIT`
    // so `@KS RECOVER_PROOF` always beats `T_RECOVER_CHAL = 15 s`.
    let precollected_recovery = if subcmd == "recover" {
        Some(v2b::collect_recovery_secret_interactive(
            backup_in.as_deref(),
        )?)
    } else {
        None
    };

    let (resolved_key_path, client_key) = if subcmd == "session" {
        // SF-1: Honor explicit `--key <path>` for delegated `session-add` invocations;
        // otherwise generate an ephemeral per-session RAM-only key (never written to disk).
        if let Some(p) = key_path {
            let key = load_or_create_client_key(&p)?;
            (p, key)
        } else {
            let dummy_path = default_key_path().unwrap_or_default();
            (dummy_path, v2b::fill_nonzero_os_rng::<32>()?)
        }
    } else {
        let p = match key_path {
            Some(p) => p,
            None => default_key_path()?,
        };
        let key = load_or_create_client_key(&p)?;
        (p, key)
    };
    let radios_path = known_radios_path(&resolved_key_path);
    let pinned_radio_pub = if matches!(subcmd, "session" | "recover") {
        None
    } else {
        lookup_pinned_radio(&radios_path, &port_path)?
    };
    let port_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&port_path)
        .map_err(|e| format!("open {port_path}: {e}"))?;
    configure_serial_port(&port_path)?;
    clear_dtr_rts(&port_file);
    let mut write_file = port_file
        .try_clone()
        .map_err(|e| format!("clone {port_path}: {e}"))?;
    let mut reader = BufReader::new(port_file);

    // Flush any partial boot line on the remote UART.
    write!(write_file, "\r\n")
        .and_then(|()| write_file.flush())
        .ok();

    if let Some(secret_input) = precollected_recovery {
        let ok = v2b::run_recover_flow(
            &mut reader,
            &mut write_file,
            *client_key,
            secret_input,
            &radios_path,
            &port_path,
            expect_radio.as_deref(),
            backup_out.as_deref(),
            !no_rotate,
            KsrbKdfParams::NATIVE_DEFAULT,
            false,
        )?;
        println!("[kestrel-cli] Recovery flow finished: {ok}");
        return Ok(());
    }

    let (mut sess, was_bonded) = connect_with_boot_retry(
        &mut reader,
        &mut write_file,
        *client_key,
        pinned_radio_pub,
        trust_bonded,
        expect_radio.as_deref(),
    )?;
    println!(
        "[kestrel-cli] Noise_XX v2 session UP | sas={:06} | bonded={} | KEY {}",
        sess.sas_code(),
        was_bonded,
        format_radio_key_grouped(sess.remote_static_pub())
    );

    if subcmd == "enroll" {
        if was_bonded {
            return Err(
                "radio already trusts this client key; use `recovery-rotate` or `bond-list` instead of `enroll`"
                    .to_string(),
            );
        }
        v2b::run_enroll_flow(
            &mut reader,
            &mut write_file,
            &mut sess,
            &radios_path,
            &port_path,
            no_recovery,
            accept_existing,
            backup_out.as_deref(),
            KsrbKdfParams::NATIVE_DEFAULT,
            false,
        )?;
        return Ok(());
    }

    if subcmd == "session" {
        await_physical_pairing(&mut reader, &mut sess)?;
        v2b::send_pinned_session(&mut reader, &mut write_file)?;
        println!("[kestrel-cli] Ephemeral D2 session UP (use-only, RAM-only, not persisted)");
        let inner = pos_args.first().map_or("status", String::as_str);
        if inner == "chat" {
            return run_interactive_chat(&mut reader, &mut write_file, &mut sess);
        }
        let remote_cmd = if inner == "cmd" {
            pos_args.get(1..).map(|s| s.join(" ")).unwrap_or_default()
        } else {
            inner.to_string()
        };
        if remote_cmd.is_empty() {
            return Err("empty session command".to_string());
        }
        let reply = send_encrypted_cmd(&mut reader, &mut write_file, &mut sess, &remote_cmd)?;
        println!("[kestrel-cli] (D2 ephemeral reply) {reply}");
        return Ok(());
    }

    if !sess.is_authorized() {
        await_physical_pairing(&mut reader, &mut sess)?;
        save_pinned_radio(&radios_path, &port_path, sess.remote_static_pub())?;
        send_pinned_commit(&mut reader, &mut write_file)?;
    } else if pinned_radio_pub.is_none() && trust_bonded {
        save_pinned_radio(&radios_path, &port_path, sess.remote_static_pub())?;
        println!(
            "[kestrel-cli] Pinned already-bonded radio static key: {}",
            encode_hex(sess.remote_static_pub())
        );
    }

    if matches!(
        subcmd,
        "ble-id"
            | "bond-list"
            | "bond-add"
            | "bond-revoke"
            | "session-add"
            | "companion-lock"
            | "recovery-rotate"
            | "recovery-clear"
            | "wipe"
            | "unpair"
    ) {
        let reply = v2b::run_bonded_v2b_subcommand(
            &mut reader,
            &mut write_file,
            &mut sess,
            subcmd,
            &pos_args,
            &radios_path,
            &port_path,
            backup_out.as_deref(),
            KsrbKdfParams::NATIVE_DEFAULT,
            false,
        )?;
        println!("[kestrel-cli] (Noise_XX encrypted reply) {reply}");
        return Ok(());
    }

    if subcmd == "chat" {
        return run_interactive_chat(&mut reader, &mut write_file, &mut sess);
    }

    let remote_cmd = match subcmd {
        "pair" | "status" => "status".to_string(),
        "cmd" => args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default(),
        "ble-bridge" => {
            let rest = args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default();
            if rest.is_empty() {
                "ble_bridge status".to_string()
            } else {
                format!("ble_bridge {rest}")
            }
        }
        "ble-bridge-allow" => {
            let rest = args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default();
            if rest.is_empty() {
                "ble_bridge_allow list".to_string()
            } else {
                format!("ble_bridge_allow {rest}")
            }
        }
        "ble-uplink" => {
            let rest = args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default();
            if rest.is_empty() {
                "ble_uplink status".to_string()
            } else {
                format!("ble_uplink {rest}")
            }
        }
        "mesh" => {
            let rest = args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default();
            if rest.is_empty() {
                "mesh status".to_string()
            } else {
                format!("mesh {rest}")
            }
        }
        "ota-check" => build_ota_check_cmd(args.get(idx + 1..).unwrap_or(&[]))?,
        other => return Err(format!("unknown subcommand: {other}")),
    };

    if remote_cmd.is_empty() {
        return Err("empty command".to_string());
    }
    let reply = send_encrypted_cmd(&mut reader, &mut write_file, &mut sess, &remote_cmd)?;
    println!("[kestrel-cli] (Noise_XX encrypted reply) {reply}");
    if subcmd == "ota-check" && !reply.starts_with("ok ota_verified") {
        return Err(format!("on-device OTA verification rejected: {reply}"));
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[kestrel-cli] error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn noise_xx_framed_round_trip_and_sas_match() {
        let cli_static = [0x11u8; 32];
        let dev_static = [0x22u8; 32];
        let dev_ephem = [0x33u8; 32];

        // Simulate client XX1V2 -> node XX2V2 -> client XX3V2 -> node SASV2 reveal -> encrypted MSG.
        let mut client_hs =
            CompanionHandshakeV2::new_initiator(cli_static, [0x44u8; 32], [0x55u8; 16]).ok();
        assert!(client_hs.is_some());
        if let Some(mut chs) = client_hs.take() {
            let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
            let m1_len = chs.write_msg1(&mut m1).unwrap_or(0);
            assert_eq!(m1_len, COMPANION_V2_MSG1_LEN);

            let mut node_hs =
                CompanionHandshakeV2::new_responder(dev_static, dev_ephem, [0x66u8; 16]).ok();
            assert!(node_hs.is_some());
            if let Some(mut nhs) = node_hs.take() {
                assert!(nhs.read_msg1(m1.get(..m1_len).unwrap_or(&[])).is_ok());
                let mut m2 = [0u8; 128];
                let m2_len = nhs.write_msg2(&mut m2).unwrap_or(0);
                assert_eq!(m2_len, 128);

                assert!(chs.read_msg2(m2.get(..m2_len).unwrap_or(&[])).is_ok());
                let mut m3 = [0u8; COMPANION_V2_MSG3_LEN];
                let c_res = chs.write_msg3(&mut m3).ok();
                assert!(c_res.is_some());
                if let Some((m3_len, pending)) = c_res {
                    let n_res = nhs.read_msg3(m3.get(..m3_len).unwrap_or(&[])).ok();
                    assert!(n_res.is_some());
                    if let Some((mut n_sess, reveal_nonce)) = n_res {
                        let c_sess_res = pending.verify_reveal(reveal_nonce).ok();
                        assert!(c_sess_res.is_some());
                        if let Some(mut c_sess) = c_sess_res {
                            assert_eq!(c_sess.sas_code(), n_sess.sas_code());
                            assert!(!n_sess.is_authorized());
                            n_sess.set_authorized(true);
                            c_sess.set_authorized(true);

                            let mut ct = [0u8; 128];
                            let ct_len = c_sess.encrypt_message(b"status", &mut ct).unwrap_or(0);
                            let mut dec = [0u8; 128];
                            let dec_len = n_sess
                                .decrypt_message(ct.get(..ct_len).unwrap_or(&[]), &mut dec)
                                .unwrap_or(0);
                            assert_eq!(dec.get(..dec_len), Some(b"status".as_slice()));

                            // Verify read_ks_line skips interleaved logs
                            let sample = b"[KESTREL RX] noise\n@KS MSG deadbeef\n";
                            let mut cur = Cursor::new(sample.as_slice());
                            assert_eq!(read_ks_line(&mut cur), Ok("MSG deadbeef".to_string()));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn ota_sign_and_verify_round_trip_and_rollback_guard() {
        let dir = std::env::temp_dir().join(format!("kestrel_cli_ota_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let seed_p = dir.join("release.seed");
        let img_p = dir.join("fw.bin");
        let man_p = dir.join("fw.kmanifest");
        let _ = fs::write(&img_p, b"KESTREL-V1-TEST-FIRMWARE-IMAGE-PAYLOAD");

        assert!(run_ota_subcommand("ota-keygen", &[seed_p.display().to_string()]).is_ok());
        let seed_bytes = fs::read(&seed_p).unwrap_or_default();
        let mut seed_arr = [0u8; 32];
        if seed_bytes.len() == 32 {
            seed_arr.copy_from_slice(&seed_bytes);
        }
        let pub_hex = encode_hex(
            NodeIdentity::from_seeds(seed_arr, [0x4B; 32])
                .map_or([0u8; 32], |id| *id.ed_pub())
                .as_slice(),
        );

        assert!(run_ota_subcommand(
            "ota-sign",
            &[
                seed_p.display().to_string(),
                "0x32040001".to_string(),
                "1.2.0".to_string(),
                "5".to_string(),
                img_p.display().to_string(),
                man_p.display().to_string(),
            ]
        )
        .is_ok());

        // Valid verify passes
        assert!(run_ota_subcommand(
            "ota-verify",
            &[
                pub_hex.clone(),
                "0x32040001".to_string(),
                "5".to_string(),
                man_p.display().to_string(),
                img_p.display().to_string(),
            ]
        )
        .is_ok());

        // Rollback (current floor 6 > manifest 5) MUST fail closed
        assert!(run_ota_subcommand(
            "ota-verify",
            &[
                pub_hex.clone(),
                "0x32040001".to_string(),
                "6".to_string(),
                man_p.display().to_string(),
                img_p.display().to_string(),
            ]
        )
        .is_err());

        // Wrong target board MUST fail closed
        assert!(run_ota_subcommand(
            "ota-verify",
            &[
                pub_hex.clone(),
                "0x32030001".to_string(),
                "1".to_string(),
                man_p.display().to_string(),
                img_p.display().to_string(),
            ]
        )
        .is_err());

        // `build_ota_check_cmd` formats a valid <=384-byte Noise_XX companion command
        let check_cmd = build_ota_check_cmd(&[
            pub_hex,
            "0x32040001".to_string(),
            "5".to_string(),
            man_p.display().to_string(),
        ]);
        assert!(check_cmd.is_ok());
        if let Ok(cmd_str) = check_cmd {
            assert!(cmd_str.starts_with("ota_check "));
            assert!(cmd_str.len() <= 384);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn opaque_bridge_forward_enforces_consent_and_via_bridge_loop_guard() {
        use kestrel_core::wire::{FrameHeader, FrameType, TRANSIT_VIA_BRIDGE};

        let mut br_a = OpaqueBridge::<64>::new(DEFAULT_BRIDGE_MAX_HOPS, 32, 10_000);
        let mut br_b = OpaqueBridge::<64>::new(DEFAULT_BRIDGE_MAX_HOPS, 32, 10_000);

        let mut raw_no_consent = [0u8; 40];
        let hdr_no = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::GroupData,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: true,
            qos_class: 1,
            src_id: [1u8; 8],
            dst_tag: [2u8; 4],
            epoch: 1,
            seq: 1,
        };
        assert!(hdr_no.encode(&mut raw_no_consent).is_ok());
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        assert_eq!(
            bridge_relay_frame(&mut br_a, &mut br_b, &raw_no_consent, 100, &mut out),
            Err(BridgeError::NotBridgeable)
        );

        let mut raw_ok = [0u8; 40];
        let mut hdr_ok = hdr_no;
        hdr_ok.ok_to_bridge = true;
        hdr_ok.seq = 2;
        assert!(hdr_ok.encode(&mut raw_ok).is_ok());
        let n = bridge_relay_frame(&mut br_a, &mut br_b, &raw_ok, 100, &mut out).unwrap_or(0);
        assert_eq!(n, raw_ok.len());
        assert_eq!(out.first().copied(), Some(DEFAULT_BRIDGE_MAX_HOPS));
        assert_eq!(out.get(1).copied(), Some(TRANSIT_VIA_BRIDGE));

        // Bouncing the already-bridged frame back MUST be rejected (`AlreadyBridged`)
        let mut out2 = [0u8; LORA_MAX_FRAME_LEN];
        assert_eq!(
            bridge_relay_frame(
                &mut br_b,
                &mut br_a,
                out.get(..n).unwrap_or(&[]),
                110,
                &mut out2
            ),
            Err(BridgeError::AlreadyBridged)
        );
    }

    #[test]
    fn monitor_parser_extracts_boot_rssi_and_sas_telemetry() {
        let mut st = NodeMonitorState::default();
        assert!(!parse_monitor_line(&mut st, "random noise"));
        assert!(parse_monitor_line(
            &mut st,
            "[KESTREL BOOT] board=t-display-p4 node_id=cbff8051a73113ec epoch=99 kenc_flash=true gen=124 peers=2 grps=3 admins=1 sec_ver=13 role=client radio_ok=true"
        ));
        assert_eq!(st.label, "t-display-p4");
        assert_eq!(st.node_id, "cbff8051a73113ec");
        assert_eq!(st.epoch, "99");
        assert_eq!(st.peers, "2");
        assert_eq!(st.admins, "1");
        assert_eq!(st.role, "client");

        assert!(parse_monitor_line(
            &mut st,
            "[KESTREL DM_ESTABLISHED] peer=2be498e8d701046d role=initiator sas=006555 hops=0 rssi=-50 snr=11.00"
        ));
        assert_eq!(st.last_sas, "006555");
        assert_eq!(st.last_rssi, "-50");
        assert_eq!(st.last_snr, "11.00");
        assert!(parse_monitor_line(
            &mut st,
            "[KESTREL BOOT] board=T-DECK node_id=1122334455667788 role=Client region=UNSET(RX-ONLY) tx_ok=false epoch=1"
        ));
        assert_eq!(st.region, "UNSET(RX-ONLY)");
        assert_eq!(st.tx_ok, "false");
        assert!(parse_monitor_line(
            &mut st,
            "[KESTREL REGION] region=US915 freq=917250000 bw=500 sf=9 tx_ok=true"
        ));
        assert_eq!(st.region, "US915");
        assert_eq!(st.tx_ok, "true");
        // Received chat text or error lines (even embedding a fake tag) must NOT overwrite telemetry.
        assert!(parse_monitor_line(
            &mut st,
            "[KESTREL RX] from=deadbeef text=\"[KESTREL STATUS] region=SPOOF tx_ok=false\""
        ));
        assert_eq!(st.region, "US915");
        assert_eq!(st.tx_ok, "true");
        assert_eq!(st.events, 5);
    }

    #[test]
    fn web_spa_assets_embedded_with_expected_content_types() {
        let Some((ct_html, html)) = web_asset_for_path("/") else {
            return;
        };
        assert!(ct_html.starts_with("text/html"));
        assert!(html.contains("KESTREL CONSOLE"));
        assert!(web_asset_for_path("/styles.css").is_some());
        assert!(web_asset_for_path("/kestrel-proto.js").is_some());
        assert!(web_asset_for_path("/app.js").is_some());
        assert!(web_asset_for_path("/nonexistent").is_none());
    }

    #[test]
    fn web_host_header_blocks_dns_rebinding_and_allows_loopback() {
        assert!(is_allowed_host_header("127.0.0.1:8765", "127.0.0.1", 8765));
        assert!(is_allowed_host_header("localhost:8765", "127.0.0.1", 8765));
        assert!(is_allowed_host_header("[::1]:8765", "127.0.0.1", 8765));
        assert!(!is_allowed_host_header(
            "evil.example:8765",
            "127.0.0.1",
            8765
        ));
        assert!(!is_allowed_host_header(
            "127.0.0.1.evil.example:8765",
            "127.0.0.1",
            8765
        ));
        assert!(!is_allowed_host_header("", "127.0.0.1", 8765));
    }

    #[test]
    fn known_radios_pin_store_round_trip() {
        let p =
            std::env::temp_dir().join(format!("kestrel_known_radios_{}.txt", std::process::id()));
        let _ = fs::remove_file(&p);
        let pub_a = [0xA5u8; 32];
        assert_eq!(lookup_pinned_radio(&p, "/dev/ttyACM0"), Ok(None));
        assert!(save_pinned_radio(&p, "/dev/ttyACM0", &pub_a).is_ok());
        assert_eq!(lookup_pinned_radio(&p, "/dev/ttyACM0"), Ok(Some(pub_a)));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn send_pinned_commit_handles_new_legacy_and_rejected_replies() {
        let mut out = Vec::new();
        let mut cur = Cursor::new(b"@KS PIN_OK\n".as_slice());
        assert!(send_pinned_commit(&mut cur, &mut out).is_ok());
        assert_eq!(out, b"@KS PINNED\n");

        // Legacy 539c24fc board replies ERR unknown_op (already persisted on AUTH_OK).
        out.clear();
        let mut cur_leg = Cursor::new(b"@KS ERR unknown_op\n".as_slice());
        assert!(send_pinned_commit(&mut cur_leg, &mut out).is_ok());

        // Unpersisted KENC flash write must fail closed rather than claiming a durable bond.
        out.clear();
        let mut cur_unpersisted = Cursor::new(b"@KS PIN_OK persisted=false\n".as_slice());
        assert!(matches!(
            send_pinned_commit(&mut cur_unpersisted, &mut out),
            Err(ref e) if e.contains("persisted=false")
        ));

        // Unexpected rejection must fail closed.
        out.clear();
        let mut cur_err = Cursor::new(b"@KS ERR no_tentative_bond\n".as_slice());
        assert!(send_pinned_commit(&mut cur_err, &mut out).is_err());
    }

    #[cfg(unix)]
    #[derive(Clone, Copy)]
    enum MockServerMode {
        Normal,
        TamperReveal,
        TamperWireSas,
        LegacyUnknownOp,
    }

    #[cfg(unix)]
    fn run_mock_xx_case_opts(
        radio_priv: [u8; 32],
        client_priv: [u8; 32],
        remote_bonded: bool,
        trust_bonded: bool,
        expect_prefix: Option<&str>,
        mode: MockServerMode,
    ) -> Result<(CompanionSession, bool), String> {
        use std::os::unix::net::UnixStream;

        let (client_sock, server_sock) =
            UnixStream::pair().map_err(|e| format!("unix pair: {e}"))?;
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let server_handle = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return;
            };
            let mut rdr = BufReader::new(server_sock);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return;
            }
            if matches!(mode, MockServerMode::LegacyUnknownOp) {
                let _ = writeln!(wr, "@KS ERR unknown_op");
                let _ = wr.flush();
                return;
            }
            let Ok(mut hs) =
                CompanionHandshakeV2::new_responder(radio_priv, [0x77u8; 32], [0x88u8; 16])
            else {
                return;
            };
            let Some(xx1_hex) = line.trim().strip_prefix("@KS XX1V2 ") else {
                return;
            };
            let Ok(xx1) = decode_hex(xx1_hex) else {
                return;
            };
            if hs.read_msg1(&xx1).is_err() {
                return;
            }
            let mut m2 = [0u8; 128];
            let Ok(m2_len) = hs.write_msg2(&mut m2) else {
                return;
            };
            if let Some(slice) = m2.get(..m2_len) {
                let _ = writeln!(wr, "@KS XX2V2 {}", encode_hex(slice));
                let _ = wr.flush();
            }
            line.clear();
            if rdr.read_line(&mut line).is_err() {
                return;
            }
            let Some(xx3_hex) = line.trim().strip_prefix("@KS XX3V2 ") else {
                return;
            };
            let Ok(xx3) = decode_hex(xx3_hex) else {
                return;
            };
            let Ok((sess, mut reveal)) = hs.read_msg3(&xx3) else {
                return;
            };
            if matches!(mode, MockServerMode::TamperReveal) {
                reveal[0] ^= 0x01;
            }
            let wire_sas = if matches!(mode, MockServerMode::TamperWireSas) {
                (sess.sas_code() + 1) % 1_000_000
            } else {
                sess.sas_code()
            };
            let _ = writeln!(
                wr,
                "@KS SASV2 {:06} {remote_bonded} {}",
                wire_sas,
                encode_hex(&reveal)
            );
            let _ = wr.flush();
        });

        let mut client_write_sock = client_sock
            .try_clone()
            .map_err(|e| format!("clone sock: {e}"))?;
        let mut client_rdr = BufReader::new(client_sock);
        let res = establish_noise_xx(
            &mut client_rdr,
            &mut client_write_sock,
            client_priv,
            None,
            trust_bonded,
            expect_prefix,
        );
        // Drop client ends BEFORE joining the mock server so any early client error
        // (e.g. OS CSPRNG fault before sending XX1V2) delivers immediate EOF instead of hanging.
        drop(client_rdr);
        drop(client_write_sock);
        let _ = server_handle.join();
        res
    }

    #[cfg(unix)]
    fn run_mock_xx_case(
        radio_priv: [u8; 32],
        client_priv: [u8; 32],
        remote_bonded: bool,
        trust_bonded: bool,
        expect_prefix: Option<&str>,
    ) -> Result<(CompanionSession, bool), String> {
        run_mock_xx_case_opts(
            radio_priv,
            client_priv,
            remote_bonded,
            trust_bonded,
            expect_prefix,
            MockServerMode::Normal,
        )
    }

    #[cfg(unix)]
    #[test]
    fn v2_reveal_tamper_and_legacy_radio_fail_closed() {
        let radio_priv = [0x42u8; 32];
        let client_priv = [0x24u8; 32];
        // Tampered reveal on first pairing -> COMMITMENT VERIFICATION FAILED.
        assert!(matches!(
            run_mock_xx_case_opts(
                radio_priv,
                client_priv,
                false,
                false,
                None,
                MockServerMode::TamperReveal
            ),
            Err(ref e) if e.contains("COMMITMENT VERIFICATION FAILED")
        ));
        // Tampered reveal on bonded reconnect -> also COMMITMENT VERIFICATION FAILED!
        let probe = run_mock_xx_case(radio_priv, client_priv, false, false, None);
        assert!(probe.is_ok());
        if let Ok((sess, _)) = probe {
            let exact_16 = encode_hex(sess.remote_static_pub().get(..8).unwrap_or(&[]));
            assert!(matches!(
                run_mock_xx_case_opts(
                    radio_priv,
                    client_priv,
                    true,
                    true,
                    Some(&exact_16),
                    MockServerMode::TamperReveal
                ),
                Err(ref e) if e.contains("COMMITMENT VERIFICATION FAILED")
            ));
        }
        // Tampered wire SAS (valid reveal, altered wire SAS) -> fails closed (`A19`).
        assert!(matches!(
            run_mock_xx_case_opts(
                radio_priv,
                client_priv,
                false,
                false,
                None,
                MockServerMode::TamperWireSas
            ),
            Err(ref e) if e.contains("SAS mismatch")
        ));
        // Legacy v1 radio returning ERR unknown_op -> clear firmware_too_old error (no downgrade).
        assert!(matches!(
            run_mock_xx_case_opts(
                radio_priv,
                client_priv,
                false,
                false,
                None,
                MockServerMode::LegacyUnknownOp
            ),
            Err(ref e) if e.contains("firmware_too_old")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn trust_bonded_expect_radio_enforces_16_hex_min_and_exact_prefix() {
        let radio_priv = [0x42u8; 32];
        let client_priv = [0x24u8; 32];
        let probe = run_mock_xx_case(radio_priv, client_priv, false, false, None);
        assert!(probe.is_ok());
        let Ok((probe_sess, false)) = probe else {
            return;
        };
        let radio_hex = encode_hex(probe_sess.remote_static_pub());
        let short_15 = radio_hex.get(..15).unwrap_or("");
        let exact_16 = radio_hex.get(..16).unwrap_or("");
        let wrong_first = if radio_hex.starts_with('0') { '1' } else { '0' };
        let wrong_16 = format!("{wrong_first}{}", radio_hex.get(1..16).unwrap_or(""));

        // 1. Missing --expect-radio on already-bonded radio must fail closed.
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, true, false, None),
            Err(ref e) if e.contains("radio already trusts this client key")
        ));
        // 2. 15-hex matching prefix (< 16 minimum) must fail closed.
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, true, true, Some(short_15)),
            Err(ref e) if e.contains("16 hex chars")
        ));
        // 3. 16 non-hex chars must fail closed.
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, true, true, Some("zzzzzzzzzzzzzzzz")),
            Err(ref e) if e.contains("16 hex chars")
        ));
        // 4. 16-hex mismatch must fail closed BOTH with --trust-bonded and outside it.
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, true, true, Some(&wrong_16)),
            Err(ref e) if e.contains("RADIO FINGERPRINT MISMATCH")
        ));
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, false, false, Some(&wrong_16)),
            Err(ref e) if e.contains("RADIO FINGERPRINT MISMATCH")
        ));
        // 5. Exact 16-hex matching prefix succeeds and authorizes the bonded session.
        assert!(matches!(
            run_mock_xx_case(radio_priv, client_priv, true, true, Some(exact_16)),
            Ok((ref sess, true)) if sess.is_authorized()
        ));
    }

    /// A6 / W17: `format_radio_key_grouped` must preserve all 64 bits (`16` uppercase hex chars,
    /// `XXXX-XXXX-XXXX-XXXX`) with zero truncation of the trailing 16 bits.
    #[test]
    fn ui_modal_a6_format_radio_key_grouped_full_64_bits_kills_w17() {
        let key = [
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0xFE, 0xDC, 0xBA, 0x98,
        ];
        assert_eq!(format_radio_key_grouped(&key), "1234-5678-9ABC-DEF0");
        let alt = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x13, 0x57];
        assert_eq!(format_radio_key_grouped(&alt), "AABB-CCDD-EEFF-1357");
    }

    /// Follow-up A6 (compromised-host defence): `key-id` must fail closed when no key exists
    /// (never silently creating a key at a typo path), create a 0600 key only with `--init`,
    /// print both full 64-hex pubkey and exact 64-bit `XXXX-XXXX-XXXX-XXXX` modal fingerprint
    /// matching `ADD BONDED SLOT?`, and never leak private-key bytes.
    #[test]
    fn key_id_fails_closed_when_missing_and_init_creates_0600_key_without_secret_leak(
    ) -> Result<(), String> {
        let mut dir = env::temp_dir();
        dir.push(format!(
            "kestrel_cli_key_id_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let key_path = dir.join("companion_key.bin");

        // 1. Missing key without `--init` must fail closed and NOT create the file.
        let err = match run_key_id_subcommand(Some(key_path.clone()), &[]) {
            Err(e) => e,
            Ok(out) => return Err(format!("missing key without --init succeeded: {out}")),
        };
        assert!(err.contains("companion key not found"), "got: {err}");
        assert!(err.contains("--init"), "got: {err}");
        assert!(!key_path.exists());

        // 2. With `--init`, creates 32-byte key (0600 on Unix) and prints matching pubkey + KEY.
        let out_init = run_key_id_subcommand(
            None,
            &[
                "--key".into(),
                key_path.display().to_string(),
                "--init".into(),
            ],
        )?;
        assert!(key_path.exists());
        let raw_priv = fs::read(&key_path).map_err(|e| format!("read created key: {e}"))?;
        assert_eq!(raw_priv.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&key_path).map_err(|e| format!("meta: {e}"))?;
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "companion key must be 0600");
        }
        let mut priv_arr = [0u8; 32];
        priv_arr.copy_from_slice(&raw_priv);
        let priv_hex = encode_hex(&priv_arr);
        let pub_arr = kestrel_core::crypto::x25519_public(&priv_arr)
            .map_err(|e| format!("x25519_public: {e:?}"))?;
        let expected_hex = encode_hex(&pub_arr);
        let expected_grouped = v2b::format_key_fp_grouped(&pub_arr);

        assert!(out_init.contains(&expected_hex));
        assert!(out_init.contains(&expected_grouped));
        assert!(
            !out_init.to_ascii_lowercase().contains(&priv_hex),
            "private key scalar must NEVER appear in key-id output"
        );

        // 3. Re-running without `--init` reads the same key and prints the exact same output.
        let out_read = run_key_id_subcommand(Some(key_path), &[])?;
        assert_eq!(out_read, out_init);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Follow-up A6: `key-id` output matches the exact grouped 64-bit key shown in `ADD BONDED SLOT?`
    /// (`bond-add`) and rejects corrupt key files or unknown flags fail-closed.
    #[test]
    fn key_id_matches_bond_add_modal_key_and_rejects_corrupt_or_bad_args() -> Result<(), String> {
        let mut dir = env::temp_dir();
        dir.push(format!(
            "kestrel_cli_key_id_kat_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
        let key_path = dir.join("known_key.bin");
        let priv_bytes = [
            0x42, 0x19, 0x7A, 0x3C, 0x91, 0x05, 0xE8, 0x2F, 0x64, 0xD1, 0x8B, 0x47, 0x55, 0xC3,
            0x10, 0x9E, 0x77, 0xA2, 0x38, 0x6B, 0xF0, 0x14, 0x83, 0x5D, 0x29, 0xCE, 0x41, 0xB6,
            0x08, 0x93, 0xDA, 0x51,
        ];
        fs::write(&key_path, priv_bytes).map_err(|e| format!("write key: {e}"))?;

        let expected_pub = kestrel_core::crypto::x25519_public(&priv_bytes)
            .map_err(|e| format!("x25519_public: {e:?}"))?;
        let expected_grouped = v2b::format_key_fp_grouped(&expected_pub);
        let expected_banner = v2b::format_confirm_prompt(
            kestrel_core::companion::ConfirmModalKind::BondAdd,
            0,
            Some(&expected_grouped),
        );

        let report = run_key_id_subcommand(Some(key_path.clone()), &[])?;
        // Verify full 64-bit (19-char XXXX-XXXX-XXXX-XXXX) parity with `ADD BONDED SLOT?`.
        let key_line = report
            .lines()
            .find(|l| l.starts_with("Radio modal KEY (64-bit):"))
            .ok_or_else(|| "missing Radio modal KEY line".to_string())?;
        let (_, rhs) = key_line
            .split_once(':')
            .ok_or_else(|| "missing colon".to_string())?;
        let printed_key = rhs.trim();
        assert_eq!(printed_key.len(), 19);
        assert_eq!(printed_key, expected_grouped);
        assert!(expected_banner.ends_with(printed_key));

        // Corrupt 31-byte key file must fail closed.
        let bad_path = dir.join("corrupt.bin");
        fs::write(&bad_path, [0xAAu8; 31]).map_err(|e| format!("write corrupt: {e}"))?;
        let bad_err = match run_key_id_subcommand(Some(bad_path), &[]) {
            Err(e) => e,
            Ok(out) => return Err(format!("corrupt 31-byte key succeeded: {out}")),
        };
        assert!(bad_err.contains("corrupt companion key"), "got: {bad_err}");

        // Unknown flags and missing `--key` value must fail closed.
        assert!(run_key_id_subcommand(Some(key_path.clone()), &["--bogus".into()]).is_err());
        assert!(run_key_id_subcommand(Some(key_path), &["--key".into()]).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
