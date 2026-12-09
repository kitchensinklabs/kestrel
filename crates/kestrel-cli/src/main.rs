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
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use kestrel_core::companion::{CompanionHandshake, CompanionSession};
use kestrel_core::crypto::{blake2s_256, NodeIdentity};
use kestrel_core::ota::{
    encode_ota_manifest, sign_ota_manifest, verify_ota_image, verify_ota_manifest, OtaManifest,
    MAX_OTA_MANIFEST_LEN,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_hal::CryptoRng;
use kestrel_hal_std::OsCryptoRng;
use kestrel_node::bridge::{BridgeError, OpaqueBridge, DEFAULT_BRIDGE_MAX_HOPS};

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

/// Load or generate a persistent 32-byte host companion static X25519 private key.
fn load_or_create_client_key(key_path: &PathBuf) -> Result<[u8; 32], String> {
    if let Ok(bytes) = fs::read(key_path) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    let mut key = [0u8; 32];
    let mut rng = OsCryptoRng;
    rng.fill_bytes(&mut key)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    if let Some(parent) = key_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(key_path)
            .map_err(|e| format!("failed to write client key: {e}"))?;
        f.write_all(&key)
            .map_err(|e| format!("failed to persist client key: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(key_path, &key).map_err(|e| format!("failed to persist client key: {e}"))?;
    }
    Ok(key)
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
fn configure_serial_port(port: &str) -> Result<(), String> {
    let status = Command::new("stty")
        .args([
            "-F", port, "115200", "cs8", "-cstopb", "-parenb", "raw", "-echo", "-hupcl", "min",
            "0", "time", "10",
        ])
        .status()
        .map_err(|e| format!("failed to invoke stty: {e}"))?;
    if !status.success() {
        return Err(format!("stty failed for {port}"));
    }
    Ok(())
}

/// Read lines until one begins with `@KS `, ignoring interleaved node RF log lines.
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

/// Perform full `Noise_XX` handshake (`XX1 -> XX2 -> XX3`) over any paired reader/writer.
fn establish_noise_xx<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    client_s_priv: [u8; 32],
    auto_confirm_sas: bool,
) -> Result<(CompanionSession, bool), String> {
    let mut rng = OsCryptoRng;
    let mut e_priv = [0u8; 32];
    rng.fill_bytes(&mut e_priv)
        .map_err(|_| "OS CSPRNG fault".to_string())?;

    let mut hs = CompanionHandshake::new(client_s_priv, e_priv, true)
        .map_err(|e| format!("handshake init failed: {e:?}"))?;

    // 1. Send XX1
    let mut m1 = [0u8; 64];
    let m1_len = hs
        .write_msg1(&[], &mut m1)
        .map_err(|e| format!("write_msg1 failed: {e:?}"))?;
    let m1_slice = m1.get(..m1_len).ok_or_else(|| "slice error".to_string())?;
    writeln!(writer, "@KS XX1 {}", encode_hex(m1_slice))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write XX1 failed: {e}"))?;

    // 2. Receive XX2
    let xx2_line = read_ks_line(reader)?;
    let xx2_hex = xx2_line
        .strip_prefix("XX2 ")
        .ok_or_else(|| format!("expected XX2, got: {xx2_line}"))?;
    let xx2_bytes = decode_hex(xx2_hex)?;
    let mut pt = [0u8; 64];
    hs.read_msg2(&xx2_bytes, &mut pt)
        .map_err(|e| format!("read_msg2 failed: {e:?}"))?;

    // 3. Send XX3 and derive transport session + 6-digit SAS
    let mut m3 = [0u8; 96];
    let (m3_len, mut sess) = hs
        .write_msg3(&[], &mut m3)
        .map_err(|e| format!("write_msg3 failed: {e:?}"))?;
    let m3_slice = m3.get(..m3_len).ok_or_else(|| "slice error".to_string())?;
    writeln!(writer, "@KS XX3 {}", encode_hex(m3_slice))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write XX3 failed: {e}"))?;

    // 4. Receive SAS status from node and cross-check 6-digit SAS match
    let sas_line = read_ks_line(reader)?;
    let sas_rest = sas_line
        .strip_prefix("SAS ")
        .ok_or_else(|| format!("expected SAS, got: {sas_line}"))?;
    let mut parts = sas_rest.split_whitespace();
    let node_sas_str = parts.next().ok_or_else(|| "missing SAS".to_string())?;
    let already_auth = parts.next() == Some("true");
    let node_sas = node_sas_str
        .parse::<u32>()
        .map_err(|_| "invalid SAS integer".to_string())?;
    if node_sas != sess.sas_code() {
        return Err(format!(
            "SAS mismatch! client={:06} node={:06}",
            sess.sas_code(),
            node_sas
        ));
    }

    if already_auth {
        sess.set_authorized(true);
        return Ok((sess, true));
    }

    if auto_confirm_sas {
        writeln!(writer, "@KS AUTH {:06}", sess.sas_code())
            .and_then(|()| writer.flush())
            .map_err(|e| format!("write AUTH failed: {e}"))?;
        let auth_resp = read_ks_line(reader)?;
        if auth_resp != "AUTH_OK" {
            return Err(format!("pairing rejected: {auth_resp}"));
        }
        sess.set_authorized(true);
        return Ok((sess, false));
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
    let mut ct = [0u8; 448];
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
    let mut pt = [0u8; 448];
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
        "[kestrel-chat] commands: <text> | /dm <16hex> <text> | /pair <16hex> | /peers | /tail | /status | /beacon | /quit"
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
        } else if trimmed == "/peers" {
            "peers".to_string()
        } else if trimmed == "/tail" {
            "tail".to_string()
        } else if trimmed == "/beacon" {
            "beacon".to_string()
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

fn default_key_path() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".config/kestrel/companion_key.bin")
    } else {
        PathBuf::from("/tmp/kestrel_companion_key.bin")
    }
}

fn print_usage() {
    eprintln!(
        "Kestrel v1 Companion CLI & Web Console\n\n\
         Usage:\n  \
           kestrel-cli web [--host 127.0.0.1] [--port 8765]\n  \
           kestrel-cli ports\n  \
           kestrel-cli --port <serial_dev> [--key <path>] [--yes] <pair | status | chat | cmd <args...> | ota-check <pub_hex_64> <board_id> <min_sec_ver> <manifest>>\n  \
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

fn poll_serial_lines(file: &mut File, acc: &mut String, lines_out: &mut Vec<String>) {
    let mut tmp = [0u8; 512];
    if let Ok(n) = file.read(&mut tmp) {
        if n > 0 {
            if let Some(chunk) = tmp.get(..n) {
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
        "{:<14} {:<16} {:<8} {:<4} {:<5} {:<6} {:<6} {:<6} {:<6}",
        "BOARD", "NODE_ID", "ROLE", "EP", "PEERS", "ADMINS", "RSSI", "SNR", "EVENTS"
    );
    for (_, _, st) in nodes {
        println!(
            "{:<14} {:<16} {:<8} {:<4} {:<5} {:<6} {:<6} {:<6} {:<6}",
            st.label,
            or_dash(&st.node_id),
            or_dash(&st.role),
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
    let mut seed = [0u8; 32];
    let mut rng = OsCryptoRng;
    rng.fill_bytes(&mut seed)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    let id =
        NodeIdentity::from_seeds(seed, [0x4B; 32]).map_err(|e| format!("keygen failed: {e:?}"))?;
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
        f.write_all(&seed)
            .map_err(|e| format!("write {out_path}: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(out_path, &seed).map_err(|e| format!("write {out_path}: {e}"))?;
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

    let seed_bytes = fs::read(seed_path).map_err(|e| format!("read seed {seed_path}: {e}"))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| "OTA seed file must be exactly 32 bytes".to_string())?;
    let board_id = parse_u32_auto(board_arg)?;
    let sec_ver = parse_u32_auto(sec_arg)?;
    let image = fs::read(image_path).map_err(|e| format!("read image {image_path}: {e}"))?;
    let image_size =
        u32::try_from(image.len()).map_err(|_| "firmware image exceeds u32 length".to_string())?;
    let digest = blake2s_256(&image);

    let authority =
        NodeIdentity::from_seeds(seed, [0x4B; 32]).map_err(|e| format!("invalid seed: {e:?}"))?;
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
    auto_confirm: bool,
) -> Result<(CompanionSession, bool), String> {
    if let Ok(res) = establish_noise_xx(reader, writer, client_key, auto_confirm) {
        return Ok(res);
    }
    // USB-UART bridges (e.g. CH343 on T-Display-P4) pulse DTR/RTS on open;
    // allow MCU boot (~1.4s), drain boot output, and retry Noise_XX handshake once.
    std::thread::sleep(std::time::Duration::from_millis(1400));
    let mut drain = String::new();
    while reader.read_line(&mut drain).unwrap_or(0) > 0 {
        drain.clear();
    }
    write!(writer, "\r\n").and_then(|()| writer.flush()).ok();
    establish_noise_xx(reader, writer, client_key, auto_confirm)
}

fn authorize_sas_interactive<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sess: &mut CompanionSession,
) -> Result<(), String> {
    print!(
        "Confirm 6-digit SAS {:06} matches device display [y/N]: ",
        sess.sas_code()
    );
    let _ = io::stdout().flush();
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("stdin read failed: {e}"))?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        return Err("pairing aborted by user".to_string());
    }
    writeln!(writer, "@KS AUTH {:06}", sess.sas_code())
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write AUTH failed: {e}"))?;
    let auth_resp = read_ks_line(reader)?;
    if auth_resp != "AUTH_OK" {
        return Err(format!("pairing rejected: {auth_resp}"));
    }
    sess.set_authorized(true);
    Ok(())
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

fn run_web_server(args: &[String]) -> Result<(), String> {
    let mut bind = "127.0.0.1".to_string();
    let mut port: u16 = 8080;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--bind" => {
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
        let mut req_buf = [0u8; 2048];
        let n = stream.read(&mut req_buf).unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
        let req_path = req_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        if let Some((ctype, body)) = web_asset_for_path(req_path) {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body.as_bytes());
        } else {
            let not_found = "404 Not Found\n";
            let header = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                not_found.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(not_found.as_bytes());
        }
        let _ = stream.flush();
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut port: Option<String> = None;
    let mut key_path = default_key_path();
    let mut auto_yes = false;
    let mut idx = 0usize;

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--port" => {
                port = args.get(idx + 1).cloned();
                idx += 2;
            }
            "--key" => {
                if let Some(p) = args.get(idx + 1) {
                    key_path = PathBuf::from(p);
                }
                idx += 2;
            }
            "--yes" => {
                auto_yes = true;
                idx += 1;
            }
            _ => break,
        }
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
            "bridge" => return run_bridge_daemon(tail),
            "monitor" => return run_monitor(tail),
            "web" => return run_web_server(tail),
            "ota-keygen" | "ota-sign" | "ota-verify" => return run_ota_subcommand(first, tail),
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

    let client_key = load_or_create_client_key(&key_path)?;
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

    let (mut sess, was_bonded) = connect_with_boot_retry(
        &mut reader,
        &mut write_file,
        client_key,
        auto_yes || subcmd == "pair",
    )?;
    println!(
        "[kestrel-cli] Noise_XX session UP | sas={:06} | bonded={} | node_static={}...",
        sess.sas_code(),
        was_bonded,
        encode_hex(&sess.remote_static_pub()[..6])
    );

    if !sess.is_authorized() {
        authorize_sas_interactive(&mut reader, &mut write_file, &mut sess)?;
    }

    if subcmd == "chat" {
        return run_interactive_chat(&mut reader, &mut write_file, &mut sess);
    }

    let remote_cmd = match subcmd {
        "pair" | "status" => "status".to_string(),
        "cmd" => args.get(idx + 1..).map(|s| s.join(" ")).unwrap_or_default(),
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

        // Simulate client XX1 -> node XX2 -> client XX3 -> encrypted MSG round-trip.
        let mut client_hs = CompanionHandshake::new(cli_static, [0x44u8; 32], true).ok();
        assert!(client_hs.is_some());
        if let Some(mut chs) = client_hs.take() {
            let mut m1 = [0u8; 64];
            let m1_len = chs.write_msg1(&[], &mut m1).unwrap_or(0);
            assert_eq!(m1_len, 32);

            let mut node_hs = CompanionHandshake::new(dev_static, dev_ephem, false).ok();
            assert!(node_hs.is_some());
            if let Some(mut nhs) = node_hs.take() {
                let mut pt = [0u8; 64];
                assert!(nhs
                    .read_msg1(m1.get(..m1_len).unwrap_or(&[]), &mut pt)
                    .is_ok());
                let mut m2 = [0u8; 128];
                let m2_len = nhs.write_msg2(&[], &mut m2).unwrap_or(0);
                assert!(m2_len >= 80);

                assert!(chs
                    .read_msg2(m2.get(..m2_len).unwrap_or(&[]), &mut pt)
                    .is_ok());
                let mut m3 = [0u8; 128];
                let c_res = chs.write_msg3(&[], &mut m3).ok();
                assert!(c_res.is_some());
                if let Some((m3_len, mut c_sess)) = c_res {
                    let n_res = nhs.read_msg3(m3.get(..m3_len).unwrap_or(&[]), &mut pt).ok();
                    assert!(n_res.is_some());
                    if let Some((_, mut n_sess)) = n_res {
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
        assert_eq!(st.events, 2);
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
}
