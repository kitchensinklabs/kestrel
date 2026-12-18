// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §2.3–§2.4 host companion v2b flows:
//! - Guarded enrollment (`@KS PINNED enroll`, `enroll_status`, `enroll_wipe`, `enroll_commit`)
//! - Per-session RAM-only ephemeral mode (`D2`: `@KS PINNED session`)
//! - Two-factor identity-keeping recovery (`@KS RECOVER_INIT` -> `RECOVER_CHAL` -> `RECOVER_PROOF` -> `RECOVER_READY` -> `RECOVER_OK`)
//! - Multi-slot bond & recovery anchor management (`bond_list`, `bond_add`, `bond_revoke`, `session_add`, `recovery_set`, `recovery_clear`, `wipe`)
//! - Dual-form `KSRK1` paper + UTF-8 terminal QR issuance (stdout only, zero plaintext secret written to disk) and `.ksrb` Argon2id-wrapped digital backup creation/verification.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use kestrel_core::companion::CompanionSession;
use kestrel_core::recovery::{
    decode_ksrk1, derive_recovery_keypair, encode_ksrk1, is_valid_slot_label,
    sign_recovery_challenge, sign_recovery_pop, KSRK1_CANONICAL_LEN,
};
use kestrel_core::recovery_backup::{
    decode_ksrb_armor, encode_ksrb_armor, generate_bip39_passphrase, parse_ksrb_header,
    render_ksrk1_terminal_qr, unwrap_recovery_backup, wrap_recovery_backup, KsrbHeader,
    KsrbKdfParams, KSRB_BINARY_LEN,
};
use kestrel_hal::CryptoRng;
use kestrel_hal_std::OsCryptoRng;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    await_physical_pairing, connect_with_boot_retry, decode_hex, encode_hex, read_ks_line,
    save_pinned_radio, send_encrypted_cmd, send_pinned_commit,
};

/// Operational privacy warning printed before every paper `KSRK1` + QR display (`RFC-0005 §2.4.2`).
const PAPER_PRIVACY_WARNING: &str = "\
[kestrel-cli] PRIVACY WARNING:\n\
  - Network/OS print spoolers may cache printed pages.\n\
  - Photographing a QR code with a phone may upload it to cloud photo backups.\n\
  - Handwrite the KSRK1 code on paper and use the passphrase-wrapped .ksrb backup for digital/cloud storage.";

/// Parsed fields of `@KS MSG enroll_status`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollStatus {
    /// Whether the radio was ever enrolled previously (`KEM1`).
    pub enrolled_before: bool,
    /// True iff radio is in clean factory-fresh state (`R2`).
    pub fresh: bool,
    /// True iff `KRA1` holds a factory anchor (`epoch == 0`) that MUST rotate during enrollment.
    pub factory_anchor: bool,
    /// Active recovery anchor epoch (`0` if none or factory).
    pub anchor_epoch: u32,
    /// Whether this hardware has host-isolated physical confirmation (false on Heltec Paper).
    pub local_confirm: bool,
    /// Whether standalone `companion_locked` (`KCL1`) is currently active.
    pub companion_locked: bool,
    /// 8-byte radio `node_id`.
    pub node_id: [u8; 8],
    /// 8-byte radio companion static key fingerprint (`radio_s_pub[..8]`).
    pub key_fp: [u8; 8],
    /// 32-byte `trust_digest` (`R2`).
    pub trust_digest: [u8; 32],
    /// Raw status line for user-facing trust summary inspection.
    pub raw: String,
}

/// Parsed `@KS RECOVER_CHAL <32hex chal> <16hex nid> <64hex radio_s_pub> <u32 epoch> <64hex r_pub>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoverChallenge {
    /// Fresh 16-byte single-use TRNG challenge (`T_RECOVER_CHAL = 15 s`).
    pub challenge: [u8; 16],
    /// Radio `node_id` (`8` bytes).
    pub node_id: [u8; 8],
    /// Radio companion static X25519 public key (`32` bytes).
    pub radio_s_pub: [u8; 32],
    /// Active `KRA1` anchor epoch (`0` = factory anchor).
    pub epoch: u32,
    /// Active `KRA1` Ed25519 verifying public key (`32` bytes).
    pub r_pub: [u8; 32],
}

/// Compute X25519 public key from a 32-byte static secret.
pub fn x25519_pub_from_priv(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = X25519Secret::from(*priv_bytes);
    X25519Public::from(&secret).to_bytes()
}

/// Fill a fixed buffer from any `CryptoRng` and reject all-zero output (CSPRNG fault guard, `SF-5`).
pub fn fill_nonzero_rng<const N: usize, R: CryptoRng>(
    rng: &mut R,
) -> Result<Zeroizing<[u8; N]>, String> {
    let mut buf = Zeroizing::new([0u8; N]);
    rng.fill_bytes(&mut *buf)
        .map_err(|_| "OS CSPRNG fault".to_string())?;
    if buf.iter().all(|&b| b == 0) {
        return Err("OS CSPRNG fault".to_string());
    }
    Ok(buf)
}

/// Fill a fixed buffer from `OsCryptoRng` and reject all-zero output (CSPRNG fault guard).
pub fn fill_nonzero_os_rng<const N: usize>() -> Result<Zeroizing<[u8; N]>, String> {
    let mut rng = OsCryptoRng;
    fill_nonzero_rng(&mut rng)
}

fn find_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix(key) {
            return Some(v);
        }
    }
    None
}

/// Parse an encrypted `enroll_status` reply from PR 2b-i firmware.
pub fn parse_enroll_status(reply: &str) -> Result<EnrollStatus, String> {
    if !reply.starts_with("ok ") {
        return Err(format!("enroll_status rejected: {reply}"));
    }
    let enrolled_before = find_kv(reply, "enrolled_before=") == Some("1");
    let fresh = find_kv(reply, "fresh=") == Some("1");
    let factory_anchor = find_kv(reply, "factory_anchor=") == Some("1");
    let anchor_epoch = find_kv(reply, "anchor_epoch=")
        .ok_or_else(|| format!("missing anchor_epoch in enroll_status: {reply}"))?
        .parse::<u32>()
        .map_err(|_| format!("invalid anchor_epoch in enroll_status: {reply}"))?;
    let local_confirm = find_kv(reply, "local_confirm=") == Some("1");
    let companion_locked = find_kv(reply, "companion_locked=") == Some("1");

    let nid_hex = find_kv(reply, "node_id=")
        .ok_or_else(|| format!("missing node_id in enroll_status: {reply}"))?;
    let node_id: [u8; 8] = decode_hex(nid_hex)?
        .try_into()
        .map_err(|_| "invalid node_id length in enroll_status".to_string())?;

    let fp_hex = find_kv(reply, "key_fp=")
        .ok_or_else(|| format!("missing key_fp in enroll_status: {reply}"))?;
    let key_fp: [u8; 8] = decode_hex(fp_hex)?
        .try_into()
        .map_err(|_| "invalid key_fp length in enroll_status".to_string())?;

    let dig_hex = find_kv(reply, "trust_digest=")
        .ok_or_else(|| format!("missing trust_digest in enroll_status: {reply}"))?;
    let trust_digest: [u8; 32] = decode_hex(dig_hex)?
        .try_into()
        .map_err(|_| "invalid trust_digest length in enroll_status".to_string())?;

    Ok(EnrollStatus {
        enrolled_before,
        fresh,
        factory_anchor,
        anchor_epoch,
        local_confirm,
        companion_locked,
        node_id,
        key_fp,
        trust_digest,
        raw: reply.to_string(),
    })
}

/// Parse a `@KS RECOVER_CHAL ...` payload (already stripped of `@KS `).
pub fn parse_recover_chal(line: &str) -> Result<RecoverChallenge, String> {
    let rest = line
        .strip_prefix("RECOVER_CHAL ")
        .ok_or_else(|| format!("expected RECOVER_CHAL, got: {line}"))?;
    let mut parts = rest.split_whitespace();
    let chal_hex = parts
        .next()
        .ok_or_else(|| "missing challenge in RECOVER_CHAL".to_string())?;
    let nid_hex = parts
        .next()
        .ok_or_else(|| "missing node_id in RECOVER_CHAL".to_string())?;
    let spub_hex = parts
        .next()
        .ok_or_else(|| "missing radio_s_pub in RECOVER_CHAL".to_string())?;
    let epoch_str = parts
        .next()
        .ok_or_else(|| "missing epoch in RECOVER_CHAL".to_string())?;
    let rpub_hex = parts
        .next()
        .ok_or_else(|| "missing r_pub in RECOVER_CHAL".to_string())?;
    if parts.next().is_some() {
        return Err("unexpected trailing tokens in RECOVER_CHAL".to_string());
    }
    let challenge: [u8; 16] = decode_hex(chal_hex)?
        .try_into()
        .map_err(|_| "invalid challenge length in RECOVER_CHAL".to_string())?;
    let node_id: [u8; 8] = decode_hex(nid_hex)?
        .try_into()
        .map_err(|_| "invalid node_id length in RECOVER_CHAL".to_string())?;
    let radio_s_pub: [u8; 32] = decode_hex(spub_hex)?
        .try_into()
        .map_err(|_| "invalid radio_s_pub length in RECOVER_CHAL".to_string())?;
    let epoch = epoch_str
        .parse::<u32>()
        .map_err(|_| format!("invalid epoch in RECOVER_CHAL: {epoch_str}"))?;
    let r_pub: [u8; 32] = decode_hex(rpub_hex)?
        .try_into()
        .map_err(|_| "invalid r_pub length in RECOVER_CHAL".to_string())?;
    Ok(RecoverChallenge {
        challenge,
        node_id,
        radio_s_pub,
        epoch,
        r_pub,
    })
}

/// Verify that a `.ksrb` header's AAD-bound fields match a live radio's `RECOVER_CHAL`
/// BEFORE running Argon2id or signing (`RFC-0005 §2.4.4`).
pub fn verify_ksrb_header_matches_challenge(
    hdr: &KsrbHeader,
    chal: &RecoverChallenge,
) -> Result<(), String> {
    if hdr.node_id != chal.node_id {
        return Err(format!(
            "backup Node-ID ({}) does not match connected radio ({})",
            encode_hex(&hdr.node_id),
            encode_hex(&chal.node_id)
        ));
    }
    let chal_fp = chal.radio_s_pub.get(..8).unwrap_or(&[]);
    if hdr.key_fp.as_slice() != chal_fp {
        return Err(format!(
            "backup Radio KEY ({}) does not match connected radio ({})",
            encode_hex(&hdr.key_fp),
            encode_hex(chal_fp)
        ));
    }
    if hdr.anchor_epoch != chal.epoch {
        return Err(format!(
            "backup recovery epoch #{} does not match radio's active epoch #{} (rotated out or wrong backup)",
            hdr.anchor_epoch, chal.epoch
        ));
    }
    if !bool::from(hdr.r_pub.ct_eq(&chal.r_pub)) {
        return Err(
            "backup recovery public key does not match radio's active recovery anchor".to_string(),
        );
    }
    Ok(())
}

/// Send `@KS PINNED enroll` and confirm `@KS PIN_OK enrolling=1`.
pub fn send_pinned_enroll<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    writeln!(writer, "@KS PINNED enroll")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write PINNED enroll failed: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp) if resp == "PIN_OK enrolling=1" => return Ok(()),
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(format!("enroll transition rejected by device: {resp}"));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {}
            Err(e) => return Err(e),
        }
    }
    Err("timed out waiting for @KS PIN_OK enrolling=1".to_string())
}

/// Send `@KS PINNED session` (`D2` ephemeral RAM-only session) and confirm `@KS PIN_OK persisted=false session=1`.
pub fn send_pinned_session<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    writeln!(writer, "@KS PINNED session")
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write PINNED session failed: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp) if resp == "PIN_OK persisted=false session=1" => return Ok(()),
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(format!("session transition rejected by device: {resp}"));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {}
            Err(e) => return Err(e),
        }
    }
    Err("timed out waiting for @KS PIN_OK persisted=false session=1".to_string())
}

/// Distinguishes explicit radio rejections (where the radio definitely did NOT commit) from
/// transport/timeout errors whose post-button outcome is unknown (`R2-1`).
enum PhysicalActionError {
    /// Device explicitly replied `@KS ERR ...`; no commit occurred on the radio.
    DeviceRejected(String),
    /// Serial I/O error or timeout; the operator may already have confirmed on the radio.
    UnknownOutcome(String),
}

impl PhysicalActionError {
    fn into_message(self) -> String {
        match self {
            Self::DeviceRejected(m) | Self::UnknownOutcome(m) => m,
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static LAST_CONFIRM_BANNER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Format the exact `Radio must show: ...` confirmation prompt banner (`A6`, `R-3`).
pub fn format_confirm_prompt(
    kind: kestrel_core::companion::ConfirmModalKind,
    arg: u16,
    expected_detail: Option<&str>,
) -> String {
    let title = kestrel_core::companion::confirm_title(kind, arg);
    match expected_detail {
        Some(detail) if !detail.is_empty() => {
            format!("Radio must show: {} / {}", title.as_str(), detail)
        }
        _ => format!("Radio must show: {}", title.as_str()),
    }
}

/// Format the leading 64 bits (8 bytes) of a 32-byte key as uppercase `XXXX-XXXX-XXXX-XXXX` (`A6`).
pub fn format_key_fp_grouped(pub_key: &[u8]) -> String {
    let mut fp8 = [0u8; 8];
    if let Some(src) = pub_key.get(..8) {
        fp8.copy_from_slice(src);
    }
    let grouped = kestrel_core::companion::format_key_bytes_4x4x4x4(&fp8);
    String::from_utf8_lossy(&grouped).into_owned()
}

/// Extract the grouped 64-bit key (`XXXX-XXXX-XXXX-XXXX`) for `slot_id` from a `bond_list` reply.
pub fn parse_bond_list_slot_key_grouped(reply: &str, slot_id: u8) -> Option<String> {
    let prefix = format!("{slot_id}:");
    for tok in reply.split_ascii_whitespace() {
        if let Some(rest) = tok.strip_prefix(&prefix) {
            let fp_hex = rest.split(':').next()?;
            let b = fp_hex.as_bytes();
            if b.len() == 16 && b.iter().all(u8::is_ascii_hexdigit) {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(b);
                let grouped = kestrel_core::companion::format_key_4x4x4x4(&arr);
                return Some(String::from_utf8_lossy(&grouped).into_owned());
            }
        }
    }
    None
}

/// Total host wait budget for a physical confirmation outcome (`90 s` device confirm window
/// + up to `10 s` asynchronous flash wipe durability flush + serial margin = `115 s`, `S-3`).
pub(crate) const CONFIRM_WAIT_SECS: u64 = 115;

/// Map a physical wipe confirmation error into plain-English guidance when the radio reports
/// an incomplete or non-durable flash erase (`ERR wipe_failed` / `ERR wipe_not_durable`),
/// dropping any stale local pin so the next session never hits a spurious key mismatch (`R-2`).
fn map_wipe_action_error(err: PhysicalActionError, radios_path: &Path, port_path: &str) -> String {
    if let PhysicalActionError::DeviceRejected(ref msg) = err {
        let code = if msg.ends_with("ERR wipe_not_durable") {
            Some("ERR wipe_not_durable")
        } else if msg.ends_with("ERR wipe_failed") {
            Some("ERR wipe_failed")
        } else {
            None
        };
        if let Some(code) = code {
            let _ = remove_pinned_radio(radios_path, port_path);
            return format!(
                "The flash erase did not finish ({code}). The radio is restarting into WIPE INCOMPLETE. Keep it powered and hold the radio button for 5 s to finish the wipe; this erases nothing beyond the wipe you asked for. If it loses power first, it may come back with its old keys — run `wipe` again."
            );
        }
    }
    err.into_message()
}

fn await_physical_action_classified<R: BufRead>(
    reader: &mut R,
    kind: kestrel_core::companion::ConfirmModalKind,
    arg: u16,
    expected_detail: Option<&str>,
    expected_prefix: &str,
) -> Result<String, PhysicalActionError> {
    let action_title = kestrel_core::companion::confirm_title(kind, arg);
    let action_label = action_title.as_str();
    let banner = format_confirm_prompt(kind, arg, expected_detail);
    #[cfg(test)]
    LAST_CONFIRM_BANNER.with(|slot| {
        *slot.borrow_mut() = banner.clone();
    });
    println!(
        "[kestrel-cli] {banner} — confirm physically on the radio button/screen (device window: 90 s)..."
    );
    let _ = io::stdout().flush();
    let deadline = Instant::now() + Duration::from_secs(CONFIRM_WAIT_SECS);
    let mut last_bucket = CONFIRM_WAIT_SECS / 10;
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp) if resp == expected_prefix || resp.starts_with(expected_prefix) => {
                return Ok(resp);
            }
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(PhysicalActionError::DeviceRejected(format!(
                    "device rejected {action_label}: {resp}"
                )));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {
                let rem = deadline.saturating_duration_since(Instant::now()).as_secs();
                let bucket = rem / 10;
                if rem > 0 && bucket < last_bucket {
                    last_bucket = bucket;
                    println!(
                        "[kestrel-cli] Waiting for physical confirmation of '{action_label}' (~{rem} s remaining)..."
                    );
                    let _ = io::stdout().flush();
                }
            }
            Err(e) => return Err(PhysicalActionError::UnknownOutcome(e)),
        }
    }
    Err(PhysicalActionError::UnknownOutcome(format!(
        "timed out waiting for physical confirmation of '{action_label}'"
    )))
}

/// Wait up to [`CONFIRM_WAIT_SECS`] (`115 s`) for a host-isolated physical confirmation outcome (`@KS <expected_prefix>...`).
pub fn await_physical_action<R: BufRead>(
    reader: &mut R,
    kind: kestrel_core::companion::ConfirmModalKind,
    arg: u16,
    expected_detail: Option<&str>,
    expected_prefix: &str,
) -> Result<String, String> {
    await_physical_action_classified(reader, kind, arg, expected_detail, expected_prefix)
        .map_err(PhysicalActionError::into_message)
}

/// Verify that a user's type-back input matches the last 2 groups (`8` Bech32m chars) of `ksrk1`.
pub fn verify_ksrk1_typeback(canonical_ksrk1: &str, typed: &str) -> bool {
    if canonical_ksrk1.len() != KSRK1_CANONICAL_LEN {
        return false;
    }
    // Canonical format: "KSRK1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-GGGG-HHHH"
    // Last 2 groups are the final 9 chars ("GGGG-HHHH"), or 8 chars without hyphen.
    let expected_raw: String = canonical_ksrk1
        .get(canonical_ksrk1.len().saturating_sub(9)..)
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let got_raw: String = typed
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    expected_raw.len() == 8 && bool::from(expected_raw.as_bytes().ct_eq(got_raw.as_bytes()))
}

/// Remove a port entry from `known_radios.txt` (e.g. after full wipe).
pub fn remove_pinned_radio(store_path: &Path, port_key: &str) -> Result<(), String> {
    let Ok(existing) = fs::read_to_string(store_path) else {
        return Ok(());
    };
    let mut kept = Vec::new();
    for line in existing.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        if !first.is_empty() && first != port_key {
            kept.push(line.to_string());
        }
    }
    let body = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(store_path)
            .map_err(|e| format!("update known_radios: {e}"))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 known_radios: {e}"))?;
        f.write_all(body.as_bytes())
            .map_err(|e| format!("update known_radios: {e}"))?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        fs::write(store_path, body).map_err(|e| format!("update known_radios: {e}"))?;
    }
    Ok(())
}

/// Read a secret line from stdin, disabling terminal echo on Unix TTYs (`termios`).
/// Does NOT trim spaces (preserving exact passphrase bytes per `RFC-0005 §2.4.4`).
pub fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();

    // SAFETY: `STDIN_FILENO` is a valid fd and `tio` is zero-initialized before POSIX `tcgetattr`/`tcsetattr`.
    #[cfg(unix)]
    let saved_termios = unsafe {
        let fd = libc::STDIN_FILENO;
        if libc::isatty(fd) == 1 {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &raw mut tio) == 0 {
                let orig = tio;
                tio.c_lflag &= !libc::ECHO;
                let _ = libc::tcsetattr(fd, libc::TCSANOW, &raw const tio);
                Some((fd, orig))
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut buf = Zeroizing::new(String::new());
    let res = io::stdin()
        .read_line(&mut buf)
        .map_err(|e| format!("stdin read failed: {e}"));

    #[cfg(unix)]
    if let Some((fd, orig)) = saved_termios {
        // SAFETY: restoring the exact `termios` structure saved from `tcgetattr` above.
        unsafe {
            let _ = libc::tcsetattr(fd, libc::TCSANOW, &raw const orig);
        }
        eprintln!();
    }

    res?;
    // Strip ONLY the line terminator (`\n` or `\r\n`), NEVER leading/trailing spaces!
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
    }
    Ok(buf)
}

fn read_prompt_line(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("stdin read failed: {e}"))?;
    Ok(line.trim().to_string())
}

/// Parse a `.ksrb` file (accepts either ASCII-armored text or raw 129-byte binary).
pub fn load_ksrb_blob(path: &Path) -> Result<[u8; KSRB_BINARY_LEN], String> {
    let raw = fs::read(path).map_err(|e| format!("read backup {}: {e}", path.display()))?;
    if raw.len() == KSRB_BINARY_LEN && raw.starts_with(b"KSRB") {
        let arr: [u8; KSRB_BINARY_LEN] = raw
            .try_into()
            .map_err(|_| "invalid binary .ksrb length".to_string())?;
        let _ = parse_ksrb_header(&arr).map_err(|e| format!("invalid .ksrb header: {e:?}"))?;
        return Ok(arr);
    }
    let text = String::from_utf8(raw).map_err(|_| "invalid UTF-8 in armored .ksrb".to_string())?;
    decode_ksrb_armor(&text).map_err(|e| format!("invalid armored .ksrb: {e:?}"))
}

/// Staged `.ksrb` backup file written to a sibling `create_new` (`0600`) temp path and
/// test-opened from disk BEFORE `enroll_commit 01` / `recovery_set 01` (`K-1`, `K-2`).
///
/// Call [`Self::commit`] strictly AFTER the radio confirms `ENROLL_OK` / `RECOVERY_OK` so a
/// failed or cancelled rotation NEVER overwrites an existing backup at `final_path`. Dropping
/// without committing automatically removes the temporary file.
pub struct StagedBackupFile {
    tmp_path: std::path::PathBuf,
    final_path: std::path::PathBuf,
    committed: bool,
}

impl StagedBackupFile {
    /// Atomically move the verified `.ksrb` temp file into `final_path` after radio commit (`K-2`, `R2-1`).
    ///
    /// If `rename` itself fails after the radio has ALREADY committed the anchor, preserves the
    /// encrypted `0600` temp file on disk and reports its path rather than unlinking it on drop.
    pub fn commit(mut self) -> Result<(), String> {
        if let Err(e) = fs::rename(&self.tmp_path, &self.final_path) {
            self.committed = true;
            eprintln!(
                "[kestrel-cli] WARNING: failed to rename .ksrb backup to {}; encrypted 0600 staged backup preserved at {}",
                self.final_path.display(),
                self.tmp_path.display()
            );
            return Err(format!(
                "finalize .ksrb backup {} -> {}: {e} (staged 0600 backup preserved at {})",
                self.tmp_path.display(),
                self.final_path.display(),
                self.tmp_path.display()
            ));
        }
        self.committed = true;
        println!(
            "[kestrel-cli] Encrypted .ksrb backup committed (0600) to {}",
            self.final_path.display()
        );
        Ok(())
    }

    /// Keep the encrypted `0600` staged `.ksrb` file on disk when the radio commit outcome is
    /// unknown (e.g. serial disconnect/timeout after button confirmation) without clobbering
    /// `final_path`, printing its path for operator recovery (`R2-1`).
    pub fn preserve(mut self) -> std::path::PathBuf {
        self.committed = true;
        eprintln!(
            "[kestrel-cli] WARNING: radio commit outcome unknown; existing {} untouched and encrypted 0600 staged backup preserved at {}",
            self.final_path.display(),
            self.tmp_path.display()
        );
        self.tmp_path.clone()
    }
}

impl Drop for StagedBackupFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Output of [`issue_recovery_anchor_interactive`]: public anchor + PoP + optional staged `.ksrb`.
pub struct IssuedRecoveryAnchor {
    /// Derived Ed25519 recovery public key (`r_pub`).
    pub r_pub: [u8; 32],
    /// Proof-of-possession signature over `handshake_hash`.
    pub pop_sig: [u8; 64],
    /// Verified on-disk staged `.ksrb` backup awaiting `ENROLL_OK` / `RECOVERY_OK` commit (`K-1`, `K-2`).
    pub staged_backup: Option<StagedBackupFile>,
}

fn write_staged_ksrb_0600(final_path: &Path, armored: &str) -> Result<StagedBackupFile, String> {
    if let Some(parent) = final_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create backup dir: {e}"))?;
        }
    }
    let rand_tag = fill_nonzero_os_rng::<8>()?;
    let mut tmp_name = final_path.as_os_str().to_os_string();
    tmp_name.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        encode_hex(&*rand_tag)
    ));
    let tmp_path = std::path::PathBuf::from(tmp_name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("stage .ksrb backup {}: {e}", tmp_path.display()))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 staged .ksrb {}: {e}", tmp_path.display()))?;
        f.write_all(armored.as_bytes())
            .map_err(|e| format!("write staged .ksrb {}: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("stage .ksrb backup {}: {e}", tmp_path.display()))?;
        f.write_all(armored.as_bytes())
            .map_err(|e| format!("write staged .ksrb {}: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }
    Ok(StagedBackupFile {
        tmp_path,
        final_path: final_path.to_path_buf(),
        committed: false,
    })
}

/// Read back a `.ksrb` file from disk, decode it, unwrap with `passphrase`, and verify both
/// `entropy` and `r_pub` in constant time (`K-1`: design v0.3 "typed twice, test-open").
fn test_open_staged_ksrb(
    staged_path: &Path,
    passphrase: &str,
    expected_entropy: &[u8; 16],
    expected_r_pub: &[u8; 32],
) -> Result<(), String> {
    let disk_blob = load_ksrb_blob(staged_path)
        .map_err(|e| format!("backup test-open read/decode failed: {e}"))?;
    let (hdr, unwrapped_entropy) = unwrap_recovery_backup(&disk_blob, passphrase)
        .map_err(|e| format!("backup test-open unwrap failed: {e:?}"))?;
    if !bool::from(unwrapped_entropy.ct_eq(expected_entropy))
        || !bool::from(hdr.r_pub.ct_eq(expected_r_pub))
    {
        return Err(
            "backup test-open verification mismatch (entropy or r_pub); aborting commit"
                .to_string(),
        );
    }
    Ok(())
}

/// Unified stage + mandatory on-disk test-open seam (`K-1`, `K-2`, `V01`).
///
/// Wraps `entropy`, armors to `.ksrb`, writes a `create_new` `0600` sibling temp file, and
/// immediately reads it back from disk and unwraps with `verify_passphrase` to confirm both
/// `entropy` and `r_pub` in constant time. Any failure drops the `StagedBackupFile` (unlinking
/// the temp file) before returning `Err`.
#[allow(clippy::too_many_arguments)]
fn stage_and_verify_ksrb_with_check(
    out_path: &Path,
    entropy: &[u8; 16],
    r_pub: &[u8; 32],
    wrap_passphrase: &str,
    verify_passphrase: &str,
    kdf_params: KsrbKdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
    next_epoch: u32,
    node_id: [u8; 8],
    key_fp: [u8; 8],
) -> Result<StagedBackupFile, String> {
    let blob = wrap_recovery_backup(
        entropy,
        wrap_passphrase,
        kdf_params,
        salt,
        nonce,
        next_epoch,
        node_id,
        key_fp,
    )
    .map_err(|e| format!("failed to wrap .ksrb backup: {e:?}"))?;
    let armored = encode_ksrb_armor(&blob, None)
        .map_err(|e| format!("failed to armor .ksrb backup: {e:?}"))?;
    let staged = write_staged_ksrb_0600(out_path, &armored)?;
    // K-1: Read back from disk, decode armor, unwrap with passphrase, and verify
    // entropy + r_pub BEFORE sending `enroll_commit 01` or `recovery_set 01`.
    println!("[kestrel-cli] Running mandatory on-disk .ksrb test-open verification...");
    test_open_staged_ksrb(&staged.tmp_path, verify_passphrase, entropy, r_pub)?;
    println!(
        "[kestrel-cli] Staged .ksrb backup verified on disk (will commit to {} after radio confirmation).",
        out_path.display()
    );
    Ok(staged)
}
/// Interactive paper `KSRK1` + UTF-8 terminal QR + optional `.ksrb` wrapped backup ceremony.
///
/// When `backup_out` is set, stages the encrypted `.ksrb` to a sibling `create_new` `0600` temp
/// file and immediately performs a full disk read-back test-open (`K-1`, `K-2`) BEFORE returning
/// `(r_pub, pop_sig)` so the caller commits the file strictly AFTER `ENROLL_OK` / `RECOVERY_OK`.
pub fn issue_recovery_anchor_interactive(
    handshake_hash: &[u8; 32],
    node_id: [u8; 8],
    key_fp: [u8; 8],
    next_epoch: u32,
    backup_out: Option<&Path>,
    kdf_params: KsrbKdfParams,
    skip_typeback_for_test: bool,
) -> Result<IssuedRecoveryAnchor, String> {
    let entropy = fill_nonzero_os_rng::<16>()?;
    let (mut r_seed, r_pub) = derive_recovery_keypair(&entropy);
    let pop_sig = sign_recovery_pop(&r_seed, handshake_hash);
    r_seed.zeroize();

    let ksrk_bytes = Zeroizing::new(encode_ksrk1(&entropy));
    let ksrk_str =
        core::str::from_utf8(&*ksrk_bytes).map_err(|_| "internal KSRK1 UTF-8 error".to_string())?;
    let qr_str = Zeroizing::new(
        render_ksrk1_terminal_qr(ksrk_str).map_err(|e| format!("QR render failed: {e:?}"))?,
    );

    println!("\n==================== KESTREL RECOVERY KEY #{next_epoch} ====================");
    println!(
        "Radio Node-ID: {}   Radio KEY: {}",
        encode_hex(&node_id),
        encode_hex(&key_fp)
    );
    println!("{PAPER_PRIVACY_WARNING}\n");
    println!("{}", *qr_str);
    println!("Paper Recovery Code (typeable): {ksrk_str}");
    println!("========================================================================\n");
    let _ = io::stdout().flush();

    let staged_backup = if let Some(out_path) = backup_out {
        let pass_rng = fill_nonzero_os_rng::<16>()?;
        let gen_pass = generate_bip39_passphrase(&pass_rng)
            .map_err(|e| format!("BIP-39 passphrase gen failed: {e:?}"))?;
        println!(
            "[kestrel-cli] Generated 7-word BIP-39 backup passphrase (77-bit, unique 4-letter prefixes):\n  {}",
            *gen_pass
        );
        let chosen = if skip_typeback_for_test {
            gen_pass
        } else {
            let custom = read_secret_line(
                "Press Enter to use the generated 7-word passphrase, or type your own passphrase: ",
            )?;
            if custom.is_empty() {
                gen_pass
            } else {
                let confirm = read_secret_line("Re-enter passphrase to confirm: ")?;
                if *custom != *confirm {
                    return Err(
                        "passphrases did not match; aborting recovery anchor setup".to_string()
                    );
                }
                custom
            }
        };
        let salt = fill_nonzero_os_rng::<16>()?;
        let nonce = fill_nonzero_os_rng::<12>()?;
        println!(
            "[kestrel-cli] Deriving Argon2id backup key (m={} MiB, t={}, p={})...",
            kdf_params.m_kib / 1024,
            kdf_params.t,
            kdf_params.p
        );
        let staged = stage_and_verify_ksrb_with_check(
            out_path, &entropy, &r_pub, &chosen, &chosen, kdf_params, *salt, *nonce, next_epoch,
            node_id, key_fp,
        )?;
        Some(staged)
    } else {
        None
    };

    if !skip_typeback_for_test {
        let typed = read_prompt_line(
            "Type back the LAST TWO groups of the KSRK1 code (e.g. CE6M-UA7L) to confirm you saved it: ",
        )?;
        if !verify_ksrk1_typeback(ksrk_str, &typed) {
            return Err(
                "KSRK1 type-back mismatch — aborting BEFORE committing anchor to radio".to_string(),
            );
        }
    }
    Ok(IssuedRecoveryAnchor {
        r_pub,
        pop_sig,
        staged_backup,
    })
}

/// Execute unified guarded enrollment (`ENROLL_WINDOW` -> `Noise_XX` v2 -> `@KS PINNED enroll`
/// -> `enroll_status` -> optional `enroll_wipe` -> `KSRK1`/`.ksrb` issuance -> `enroll_commit` -> physical confirm).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn run_enroll_flow<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sess: &mut CompanionSession,
    radios_path: &Path,
    port_path: &str,
    no_recovery: bool,
    accept_existing: bool,
    backup_out: Option<&Path>,
    kdf_params: KsrbKdfParams,
    non_interactive_test: bool,
) -> Result<String, String> {
    if !sess.is_authorized() {
        await_physical_pairing(reader, sess)?;
    }
    send_pinned_enroll(reader, writer)?;

    let status_reply = send_encrypted_cmd(reader, writer, sess, "enroll_status")?;
    let st = parse_enroll_status(&status_reply)?;
    println!("[kestrel-cli] Radio enroll_status: {}", st.raw);
    if !st.local_confirm {
        return Err(
            "device does not support host-isolated physical confirmation (no_safe_confirm_hw)"
                .to_string(),
        );
    }

    // Non-fresh radio: show non-secret trust summary, default to Wipe Radio!
    let mut use_accept_existing = false;
    if !st.fresh {
        println!(
            "[kestrel-cli] WARNING: Radio is NOT factory-fresh (enrolled_before={}, trust_digest={}).",
            st.enrolled_before,
            encode_hex(&st.trust_digest)
        );
        if accept_existing {
            use_accept_existing = true;
        } else if !non_interactive_test {
            let choice = read_prompt_line(
                "Recommended: [W]ipe Radio before enrolling, or type ACCEPT to keep existing trust config [W/ACCEPT]: ",
            )?;
            if choice.eq_ignore_ascii_case("ACCEPT") {
                use_accept_existing = true;
            } else {
                let w_reply = send_encrypted_cmd(reader, writer, sess, "enroll_wipe")?;
                if w_reply != "ok confirm_on_device" {
                    return Err(format!("enroll_wipe rejected: {w_reply}"));
                }
                let ok_line = await_physical_action_classified(
                    reader,
                    kestrel_core::companion::ConfirmModalKind::EnrollWipe,
                    0,
                    None,
                    "WIPE_OK",
                )
                .map_err(|e| map_wipe_action_error(e, radios_path, port_path))?;
                println!(
                    "[kestrel-cli] Radio wiped ({ok_line}) — device is auto-rebooting into clean factory state (~2 s). Once back up, hold the radio button 3 s to open ENROLL_WINDOW and re-run `enroll`."
                );
                return Ok(ok_line);
            }
        } else {
            return Err(format!(
                "not_factory_fresh: pass --accept-existing to accept trust_digest={}",
                encode_hex(&st.trust_digest)
            ));
        }
    }

    if st.factory_anchor && no_recovery {
        return Err(
            "factory_anchor_must_rotate: factory-anchored radio requires generating a new owner KSRK1 recovery key (cannot use --no-recovery)"
                .to_string(),
        );
    }

    let next_epoch = if st.factory_anchor {
        1
    } else {
        st.anchor_epoch.saturating_add(1).max(1)
    };

    let mut staged_backup: Option<StagedBackupFile> = None;
    let commit_detail: String;
    let mut commit_cmd = if no_recovery {
        commit_detail = "NO ANCHOR".to_string();
        "enroll_commit 00".to_string()
    } else {
        let issued = issue_recovery_anchor_interactive(
            sess.handshake_hash(),
            st.node_id,
            st.key_fp,
            next_epoch,
            backup_out,
            kdf_params,
            non_interactive_test,
        )?;
        commit_detail = format_key_fp_grouped(&issued.r_pub);
        staged_backup = issued.staged_backup;
        format!(
            "enroll_commit 01 {} {}",
            encode_hex(&issued.r_pub),
            encode_hex(&issued.pop_sig)
        )
    };

    if use_accept_existing {
        commit_cmd.push_str(" accept_existing ");
        commit_cmd.push_str(&encode_hex(&st.trust_digest));
    }

    let reply = send_encrypted_cmd(reader, writer, sess, &commit_cmd)?;
    if reply != "ok confirm_on_device" {
        return Err(format!("enroll_commit rejected: {reply}"));
    }
    let ok_line = match await_physical_action_classified(
        reader,
        kestrel_core::companion::ConfirmModalKind::EnrollCommit,
        0,
        Some(commit_detail.as_str()),
        "ENROLL_OK",
    ) {
        Ok(line) => line,
        Err(PhysicalActionError::DeviceRejected(e)) => return Err(e),
        Err(PhysicalActionError::UnknownOutcome(e)) => {
            if let Some(staged) = staged_backup {
                let kept = staged.preserve();
                return Err(format!(
                    "{e} (staged 0600 backup preserved at {})",
                    kept.display()
                ));
            }
            return Err(e);
        }
    };
    // R2-1: Commit the staged backup IMMEDIATELY after `ENROLL_OK`, BEFORE `save_pinned_radio`,
    // so a `known_radios.txt` write error can never destroy the backup for a committed anchor.
    if let Some(staged) = staged_backup {
        staged.commit()?;
    }
    save_pinned_radio(radios_path, port_path, sess.remote_static_pub())?;
    println!("[kestrel-cli] Enrollment complete: {ok_line}");
    Ok(ok_line)
}

/// Source of the 16-byte recovery secret collected BEFORE `@KS RECOVER_INIT`
/// (ensuring `@KS RECOVER_PROOF` is sent well inside the `15 s` `T_RECOVER_CHAL` machine timer).
pub enum RecoverySecretInput {
    /// Decoded 16-byte recovery entropy from a canonical `KSRK1-...` paper code.
    PaperEntropy(Zeroizing<[u8; 16]>),
    /// `.ksrb` backup ALREADY unwrapped via Argon2id BEFORE `@KS RECOVER_INIT` (`K-3`), so even
    /// heavy Argon2id parameters (`m <= 2 GiB`, `t <= 64`) never race the `15 s` `T_RECOVER_CHAL`
    /// window; `header` is still verified against `RECOVER_CHAL` before signing `RECOVER_PROOF`.
    PreUnwrappedBackup {
        /// Validated 97-byte `.ksrb` header metadata.
        header: KsrbHeader,
        /// Unwrapped 16-byte recovery entropy (zeroized on drop).
        entropy: Zeroizing<[u8; 16]>,
    },
    /// Parsed 129-byte `.ksrb` wrapped backup + user passphrase (header verified against `RECOVER_CHAL` before Argon2id unwrap).
    #[cfg_attr(not(test), allow(dead_code))]
    WrappedBackup {
        /// Validated 129-byte `.ksrb` payload.
        blob: [u8; KSRB_BINARY_LEN],
        /// User passphrase (NFKC normalized inside `unwrap_recovery_backup`, zeroized on drop).
        passphrase: Zeroizing<String>,
    },
}

/// Read `@KS` lines until `expected_prefix` (or `ERR `) arrives within `timeout_secs`,
/// retrying serial read timeouts and skipping unrelated async `@KS` events (`SF-4`).
fn read_ks_expected_line<R: BufRead>(
    reader: &mut R,
    expected_prefix: &str,
    timeout_secs: u64,
    err_context: &str,
) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        match read_ks_line(reader) {
            Ok(resp) if resp == expected_prefix || resp.starts_with(expected_prefix) => {
                return Ok(resp);
            }
            Ok(resp) if resp.starts_with("ERR ") => {
                return Err(format!("{err_context} rejected by device: {resp}"));
            }
            Ok(_) => {}
            Err(e) if e.starts_with("timeout") => {}
            Err(e) => return Err(e),
        }
    }
    Err(format!("timed out waiting for @KS {expected_prefix}"))
}

/// Execute two-factor identity-keeping recovery (`RECOVER_INIT` -> `RECOVER_CHAL` -> `RECOVER_PROOF`
/// -> `RECOVER_READY` -> physical button -> `RECOVER_OK`), then immediately re-bond `client_key`.
///
/// Note (`K-4`): when recovering a factory-anchored unit (`chal.epoch == 0`), the radio requires
/// mandatory rotation away from the factory anchor via `enroll_commit 01`. Because Condition 3
/// already authenticated the factory anchor, this flow passes `accept_existing = true` to carry
/// forward any pre-existing radio state while rotating the anchor; operators who want a clean
/// slate may run `kestrel-cli wipe` afterwards.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn run_recover_flow<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    client_key: [u8; 32],
    secret_input: RecoverySecretInput,
    radios_path: &Path,
    port_path: &str,
    expect_radio: Option<&str>,
    rotate_backup_out: Option<&Path>,
    rotate_after_recover: bool,
    kdf_params: KsrbKdfParams,
    non_interactive_test: bool,
) -> Result<String, String> {
    let new_s_pub = x25519_pub_from_priv(&client_key);

    // 1. Send `@KS RECOVER_INIT <64hex new_s_pub>` (radio must have ENROLL_WINDOW open).
    writeln!(writer, "@KS RECOVER_INIT {}", encode_hex(&new_s_pub))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write RECOVER_INIT failed: {e}"))?;

    let chal_line = read_ks_expected_line(reader, "RECOVER_CHAL ", 10, "RECOVER_INIT")?;
    let chal = parse_recover_chal(&chal_line)?;
    let radio_key64 = encode_hex(&chal.radio_s_pub);
    let mut radio_fp8 = [0u8; 8];
    if let Some(src) = chal.radio_s_pub.get(..8) {
        radio_fp8.copy_from_slice(src);
    }
    let radio_key_grouped = kestrel_core::companion::format_key_bytes_4x4x4x4(&radio_fp8);
    let radio_key16 = String::from_utf8_lossy(&radio_key_grouped);
    println!(
        "[kestrel-cli] Recovery challenge received | Node-ID {} | KEY {radio_key16} | Anchor #{}",
        encode_hex(&chal.node_id),
        chal.epoch
    );
    if let Some(exp) = expect_radio {
        let norm: String = exp
            .trim()
            .bytes()
            .filter(|&b| b != b'-' && b != b' ')
            .map(|b| (b as char).to_ascii_lowercase())
            .collect();
        if norm.len() < 16 || !encode_hex(&chal.radio_s_pub).starts_with(&norm) {
            return Err(format!(
                "RADIO FINGERPRINT MISMATCH during recovery: expected {norm}, got {radio_key16}"
            ));
        }
    }

    // 2. Resolve 16-byte entropy (checking `.ksrb` header against `RECOVER_CHAL` BEFORE Argon2id!).
    let entropy: Zeroizing<[u8; 16]> = match secret_input {
        RecoverySecretInput::PaperEntropy(ent) => {
            let (mut r_seed, derived_pub) = derive_recovery_keypair(&ent);
            r_seed.zeroize();
            if !bool::from(derived_pub.ct_eq(&chal.r_pub)) {
                return Err(
                    "KSRK1 paper code does not match this radio's active recovery anchor (wrong radio or rotated-out code)"
                        .to_string(),
                );
            }
            ent
        }
        RecoverySecretInput::PreUnwrappedBackup { header, entropy } => {
            verify_ksrb_header_matches_challenge(&header, &chal)?;
            entropy
        }
        RecoverySecretInput::WrappedBackup { blob, passphrase } => {
            let hdr =
                parse_ksrb_header(&blob).map_err(|e| format!("invalid .ksrb header: {e:?}"))?;
            verify_ksrb_header_matches_challenge(&hdr, &chal)?;
            let (_hdr, ent) = unwrap_recovery_backup(&blob, &passphrase)
                .map_err(|e| format!("failed to unwrap .ksrb backup: {e:?}"))?;
            ent
        }
    };

    // 3. Sign recovery challenge and IMMEDIATELY zeroize recovery seed & entropy.
    let (mut r_seed, _r_pub) = derive_recovery_keypair(&entropy);
    drop(entropy);
    let sig = sign_recovery_challenge(
        &r_seed,
        chal.node_id,
        &chal.radio_s_pub,
        &chal.challenge,
        &new_s_pub,
    );
    r_seed.zeroize();

    // 4. Send `@KS RECOVER_PROOF <128hex sig>` -> expect `@KS RECOVER_READY` -> physical button -> `@KS RECOVER_OK`.
    writeln!(writer, "@KS RECOVER_PROOF {}", encode_hex(&sig))
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write RECOVER_PROOF failed: {e}"))?;

    let ready_line = read_ks_expected_line(reader, "RECOVER_READY", 10, "RECOVER_PROOF")?;
    if ready_line != "RECOVER_READY" {
        return Err(format!(
            "RECOVER_PROOF rejected by device (expected RECOVER_READY): {ready_line}"
        ));
    }
    let new_key_grouped = format_key_fp_grouped(&new_s_pub);
    let rec_ok = await_physical_action(
        reader,
        kestrel_core::companion::ConfirmModalKind::RecoverUnpair,
        0,
        Some(new_key_grouped.as_str()),
        "RECOVER_OK",
    )?;
    println!("[kestrel-cli] Radio unpaired for recovery ({rec_ok}); re-bonding now...");

    // 5. Immediately run Noise_XX v2 re-bond with `client_key` (Condition 3 target matches `new_s_pub`),
    //    pinning all 256 bits (64 hex chars) of `chal.radio_s_pub` (`SF-3`).
    let (mut sess, _was_bonded) =
        connect_with_boot_retry(reader, writer, client_key, None, false, Some(&radio_key64))?;
    if chal.epoch == 0 {
        // Factory-anchored unit (`K-4`): MUST run `enroll` flow to rotate away from factory anchor!
        println!(
            "[kestrel-cli] Factory anchor (epoch 0) recovered: entering mandatory enrollment \
             rotation (accept_existing=true; Condition 3 verified this radio's factory anchor — \
             run `kestrel-cli wipe` if you want a clean slate)."
        );
        return run_enroll_flow(
            reader,
            writer,
            &mut sess,
            radios_path,
            port_path,
            false,
            true,
            rotate_backup_out,
            kdf_params,
            non_interactive_test,
        );
    }

    // Owner-anchored unit: complete `@KS PINNED` to re-bond primary slot, then optionally rotate recovery key.
    await_physical_pairing(reader, &mut sess)?;
    save_pinned_radio(radios_path, port_path, sess.remote_static_pub())?;
    send_pinned_commit(reader, writer)?;

    if rotate_after_recover {
        let next_epoch = chal.epoch.saturating_add(1).max(1);
        let key_fp: [u8; 8] = chal
            .radio_s_pub
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0u8; 8]);
        let post_bond_note = |err: String| -> String {
            format!(
                "{err}\n[kestrel-cli] IMPORTANT: The radio is ALREADY recovered and bonded to your new companion key. \
                 Recovery anchor #{} (just used on this host) is still active — run `kestrel-cli recovery-rotate` now.",
                chal.epoch
            )
        };
        let issued = issue_recovery_anchor_interactive(
            sess.handshake_hash(),
            chal.node_id,
            key_fp,
            next_epoch,
            rotate_backup_out,
            kdf_params,
            non_interactive_test,
        )
        .map_err(post_bond_note)?;
        let cmd = format!(
            "recovery_set 01 {} {}",
            encode_hex(&issued.r_pub),
            encode_hex(&issued.pop_sig)
        );
        let reply = send_encrypted_cmd(reader, writer, &mut sess, &cmd).map_err(post_bond_note)?;
        if reply != "ok confirm_on_device" {
            return Err(post_bond_note(format!("recovery_set rejected: {reply}")));
        }
        let rot_detail = format_key_fp_grouped(&issued.r_pub);
        let rot_ok = match await_physical_action_classified(
            reader,
            kestrel_core::companion::ConfirmModalKind::RecoverySet,
            next_epoch.min(u32::from(u16::MAX)) as u16,
            Some(rot_detail.as_str()),
            "RECOVERY_OK",
        ) {
            Ok(line) => line,
            Err(PhysicalActionError::DeviceRejected(e)) => return Err(post_bond_note(e)),
            Err(PhysicalActionError::UnknownOutcome(e)) => {
                if let Some(staged) = issued.staged_backup {
                    let kept = staged.preserve();
                    return Err(post_bond_note(format!(
                        "{e} (staged 0600 backup preserved at {})",
                        kept.display()
                    )));
                }
                return Err(post_bond_note(e));
            }
        };
        if let Some(staged) = issued.staged_backup {
            staged.commit()?;
        }
        println!("[kestrel-cli] Recovery key rotated: {rot_ok}");
        return Ok(rot_ok);
    }

    Ok("RECOVER_OK".to_string())
}

/// Pre-unwrap a `.ksrb` backup file BEFORE opening serial / sending `@KS RECOVER_INIT` (`K-3`),
/// so heavy Argon2id KDF parameters never race `T_RECOVER_CHAL = 15 s`.
pub fn preunwrap_ksrb_backup(
    backup_path: &Path,
    passphrase: &str,
) -> Result<RecoverySecretInput, String> {
    let blob = load_ksrb_blob(backup_path)?;
    let (header, entropy) = unwrap_recovery_backup(&blob, passphrase)
        .map_err(|e| format!("failed to unwrap .ksrb backup: {e:?}"))?;
    Ok(RecoverySecretInput::PreUnwrappedBackup { header, entropy })
}

/// Interactive helper to collect either a `KSRK1` paper code or a `.ksrb` wrapped backup + passphrase
/// (and pre-unwrap Argon2id BEFORE sending `@KS RECOVER_INIT`, `K-3`).
pub fn collect_recovery_secret_interactive(
    backup_path: Option<&Path>,
) -> Result<RecoverySecretInput, String> {
    if let Some(p) = backup_path {
        let blob = load_ksrb_blob(p)?;
        let hdr = parse_ksrb_header(&blob).map_err(|e| format!("invalid .ksrb header: {e:?}"))?;
        let key_grouped = kestrel_core::companion::format_key_bytes_4x4x4x4(&hdr.key_fp);
        println!(
            "[kestrel-cli] Loaded .ksrb backup | Node-ID {} | Radio KEY {} | Recovery Key #{} | Argon2id m={} MiB t={} p={}",
            encode_hex(&hdr.node_id),
            String::from_utf8_lossy(&key_grouped),
            hdr.anchor_epoch,
            hdr.kdf.m_kib / 1024,
            hdr.kdf.t,
            hdr.kdf.p
        );
        let passphrase = read_secret_line("Enter .ksrb backup passphrase: ")?;
        if passphrase.is_empty() {
            return Err("empty passphrase".to_string());
        }
        println!("[kestrel-cli] Unwrapping .ksrb backup before RECOVER_INIT...");
        return preunwrap_ksrb_backup(p, &passphrase);
    }
    let code = read_secret_line(
        "Enter canonical KSRK1 recovery code (KSRK1-XXXX-...; never auto-corrected): ",
    )?;
    let entropy = Zeroizing::new(decode_ksrk1(&code).map_err(|e| {
        format!("invalid KSRK1 recovery code (strict Bech32m check failed): {e:?}")
    })?);
    Ok(RecoverySecretInput::PaperEntropy(entropy))
}

/// Offline verification subcommand: `kestrel-cli recovery-verify-backup <path.ksrb>`.
/// Unwraps and checks AEAD + `r_pub` derivation without printing plaintext `KSRK1`.
pub fn run_verify_backup_offline(rest: &[String]) -> Result<(), String> {
    let path_str = rest
        .first()
        .ok_or_else(|| "usage: kestrel-cli recovery-verify-backup <path.ksrb>".to_string())?;
    let blob = load_ksrb_blob(Path::new(path_str))?;
    let hdr = parse_ksrb_header(&blob).map_err(|e| format!("invalid .ksrb header: {e:?}"))?;
    println!(
        "[kestrel-cli] Backup header | Node-ID={} | Radio KEY={} | Recovery Key #{} | Argon2id m={} MiB t={} p={}",
        encode_hex(&hdr.node_id),
        encode_hex(&hdr.key_fp),
        hdr.anchor_epoch,
        hdr.kdf.m_kib / 1024,
        hdr.kdf.t,
        hdr.kdf.p
    );
    let passphrase = read_secret_line("Enter .ksrb backup passphrase: ")?;
    let (verified_hdr, _entropy) = unwrap_recovery_backup(&blob, &passphrase)
        .map_err(|e| format!("backup verification FAILED: {e:?}"))?;
    println!(
        "[kestrel-cli] BACKUP VERIFIED OK | r_pub={} (recovery secret verified and zeroized)",
        encode_hex(&verified_hdr.r_pub)
    );
    Ok(())
}

/// Execute a bonded management command that may require physical confirmation (`bond-add`,
/// `bond-revoke`, `session-add`, `recovery-rotate`, `recovery-clear`, `wipe`).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn run_bonded_v2b_subcommand<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    sess: &mut CompanionSession,
    subcmd: &str,
    rest: &[String],
    radios_path: &Path,
    port_path: &str,
    backup_out: Option<&Path>,
    kdf_params: KsrbKdfParams,
    non_interactive_test: bool,
) -> Result<String, String> {
    match subcmd {
        "ble-id" => send_encrypted_cmd(reader, writer, sess, "ble_id"),
        "bond-list" => send_encrypted_cmd(reader, writer, sess, "bond_list"),
        "unpair" => {
            // MF-2: Firmware `unpair` takes no arguments and unconditionally unpairs the caller's
            // own slot. Refuse positional arguments loudly so an operator never accidentally
            // unpairs themselves when intending `bond-revoke <slot_id>`.
            if !rest.is_empty() {
                return Err(
                    "unpair takes no arguments and unpairs this client's own slot; use 'bond-revoke <slot_id>' to revoke another slot"
                        .to_string(),
                );
            }
            send_encrypted_cmd(reader, writer, sess, "unpair")
        }
        "bond-add" => {
            let pk_hex = rest
                .first()
                .ok_or_else(|| "usage: bond-add <64hex_s_pub> [label]".to_string())?;
            let pk = decode_hex(pk_hex)?;
            if pk.len() != 32 {
                return Err("bond-add pubkey must be 64 hex chars (32 bytes)".to_string());
            }
            let cmd = if let Some(lbl) = rest.get(1) {
                if !is_valid_slot_label(lbl.as_bytes()) {
                    return Err(
                        "invalid slot label (printable ASCII 0..=16 chars, no spaces)".to_string(),
                    );
                }
                format!("bond_add {} {lbl}", encode_hex(&pk))
            } else {
                format!("bond_add {}", encode_hex(&pk))
            };
            let reply = send_encrypted_cmd(reader, writer, sess, &cmd)?;
            if reply != "ok confirm_on_device" {
                return Err(format!("bond_add rejected: {reply}"));
            }
            let pk_grouped = format_key_fp_grouped(&pk);
            await_physical_action(
                reader,
                kestrel_core::companion::ConfirmModalKind::BondAdd,
                0,
                Some(pk_grouped.as_str()),
                "BOND_ADD_OK",
            )
        }
        "bond-revoke" => {
            let slot_str = rest
                .first()
                .ok_or_else(|| "usage: bond-revoke <slot_id>".to_string())?;
            let slot_id = slot_str
                .parse::<u8>()
                .map_err(|_| format!("invalid slot_id: {slot_str}"))?;
            let slot_key_grouped = send_encrypted_cmd(reader, writer, sess, "bond_list")
                .ok()
                .and_then(|r| parse_bond_list_slot_key_grouped(&r, slot_id));
            let cmd = format!("bond_revoke {slot_id}");
            let reply = send_encrypted_cmd(reader, writer, sess, &cmd)?;
            if reply == "ok confirm_on_device" {
                await_physical_action(
                    reader,
                    kestrel_core::companion::ConfirmModalKind::BondRevoke,
                    u16::from(slot_id),
                    slot_key_grouped.as_deref(),
                    "REVOKE_OK",
                )
            } else if reply.starts_with("ok ") {
                Ok(reply)
            } else {
                Err(format!("bond_revoke rejected: {reply}"))
            }
        }
        "session-add" => {
            let pk_hex = rest
                .first()
                .ok_or_else(|| "usage: session-add <64hex_temp_s_pub>".to_string())?;
            let pk = decode_hex(pk_hex)?;
            if pk.len() != 32 {
                return Err("session-add pubkey must be 64 hex chars (32 bytes)".to_string());
            }
            let cmd = format!("session_add {}", encode_hex(&pk));
            let reply = send_encrypted_cmd(reader, writer, sess, &cmd)?;
            if reply != "ok confirm_on_device" {
                return Err(format!("session_add rejected: {reply}"));
            }
            let pk_grouped = format_key_fp_grouped(&pk);
            await_physical_action(
                reader,
                kestrel_core::companion::ConfirmModalKind::SessionAdd,
                0,
                Some(pk_grouped.as_str()),
                "SESSION_ADD_OK",
            )
        }
        "recovery-rotate" => {
            let st_reply = send_encrypted_cmd(reader, writer, sess, "enroll_status")?;
            let st = parse_enroll_status(&st_reply)?;
            let next_epoch = st.anchor_epoch.saturating_add(1).max(1);
            let issued = issue_recovery_anchor_interactive(
                sess.handshake_hash(),
                st.node_id,
                st.key_fp,
                next_epoch,
                backup_out,
                kdf_params,
                non_interactive_test,
            )?;
            let cmd = format!(
                "recovery_set 01 {} {}",
                encode_hex(&issued.r_pub),
                encode_hex(&issued.pop_sig)
            );
            let reply = send_encrypted_cmd(reader, writer, sess, &cmd)?;
            if reply != "ok confirm_on_device" {
                return Err(format!("recovery_set rejected: {reply}"));
            }
            let rot_detail = format_key_fp_grouped(&issued.r_pub);
            let ok_line = match await_physical_action_classified(
                reader,
                kestrel_core::companion::ConfirmModalKind::RecoverySet,
                next_epoch.min(u32::from(u16::MAX)) as u16,
                Some(rot_detail.as_str()),
                "RECOVERY_OK",
            ) {
                Ok(line) => line,
                Err(PhysicalActionError::DeviceRejected(e)) => return Err(e),
                Err(PhysicalActionError::UnknownOutcome(e)) => {
                    if let Some(staged) = issued.staged_backup {
                        let kept = staged.preserve();
                        return Err(format!(
                            "{e} (staged 0600 backup preserved at {})",
                            kept.display()
                        ));
                    }
                    return Err(e);
                }
            };
            if let Some(staged) = issued.staged_backup {
                staged.commit()?;
            }
            Ok(ok_line)
        }
        "companion-lock" => {
            if !rest.is_empty() {
                return Err("companion-lock takes no arguments".to_string());
            }
            println!(
                "[kestrel-cli] WARNING: Locking companion port blocks new enrollments, bond_add, session_add, and recovery. Existing bonded slots keep reconnecting. On display-only & headless boards, unlocking is WIPE-ONLY (only T-Deck and T-Display-P4 support local UI unlock)."
            );
            let reply = send_encrypted_cmd(reader, writer, sess, "companion_lock")?;
            if reply != "ok confirm_on_device" {
                return Err(format!("companion_lock rejected: {reply}"));
            }
            await_physical_action(
                reader,
                kestrel_core::companion::ConfirmModalKind::CompanionLock,
                0,
                None,
                "COMPANION_LOCKED",
            )
        }
        "recovery-clear" => {
            let reply = send_encrypted_cmd(reader, writer, sess, "recovery_clear")?;
            if reply != "ok confirm_on_device" {
                return Err(format!("recovery_clear rejected: {reply}"));
            }
            await_physical_action(
                reader,
                kestrel_core::companion::ConfirmModalKind::RecoveryClear,
                0,
                None,
                "RECOVERY_CLEARED",
            )
        }
        "wipe" => {
            let reply = send_encrypted_cmd(reader, writer, sess, "wipe")?;
            if reply != "ok confirm_on_device" {
                return Err(format!("wipe rejected: {reply}"));
            }
            let ok_line = await_physical_action_classified(
                reader,
                kestrel_core::companion::ConfirmModalKind::BondedWipe,
                0,
                None,
                "WIPE_OK",
            )
            .map_err(|e| map_wipe_action_error(e, radios_path, port_path))?;
            let _ = remove_pinned_radio(radios_path, port_path);
            println!(
                "[kestrel-cli] Radio wiped cleanly ({ok_line}) — device is auto-rebooting into fresh factory state (~2 s)."
            );
            Ok(ok_line)
        }
        other => Err(format!("unknown v2b subcommand: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;

    use kestrel_core::companion::CompanionHandshakeV2;
    use kestrel_core::recovery::{verify_recovery_challenge, verify_recovery_pop};

    #[test]
    fn ksrk1_typeback_and_parsers_enforce_strict_checks() {
        let ent = [0x42u8; 16];
        let code_bytes = encode_ksrk1(&ent);
        let code = core::str::from_utf8(&code_bytes).unwrap_or("");
        let last9 = code.get(code.len().saturating_sub(9)..).unwrap_or("");
        assert!(verify_ksrk1_typeback(code, last9));
        assert!(verify_ksrk1_typeback(code, &last9.to_ascii_lowercase()));
        assert!(verify_ksrk1_typeback(code, &last9.replace('-', "")));
        assert!(!verify_ksrk1_typeback(code, "0000-0000"));
        assert!(!verify_ksrk1_typeback(code, "ABCD"));

        let nid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let radio_priv = [0x42u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let mut key_fp = [0u8; 8];
        key_fp.copy_from_slice(&radio_pub[..8]);
        let (_, r_pub) = derive_recovery_keypair(&ent);

        let chal_line = format!(
            "RECOVER_CHAL {} {} {} 3 {}",
            encode_hex(&[0xAAu8; 16]),
            encode_hex(&nid),
            encode_hex(&radio_pub),
            encode_hex(&r_pub)
        );
        let chal = parse_recover_chal(&chal_line).ok();
        assert!(chal.is_some());
        let Some(chal) = chal else { return };
        assert_eq!(chal.epoch, 3);
        assert_eq!(chal.node_id, nid);

        // Header match check catches every mismatch field BEFORE running Argon2id.
        let good_hdr = KsrbHeader {
            version: 1,
            kdf_id: 1,
            kdf: KsrbKdfParams::FLOOR,
            salt: [0x11u8; 16],
            aead_id: 1,
            nonce: [0x22u8; 12],
            anchor_type: 1,
            anchor_epoch: 3,
            node_id: nid,
            key_fp,
            r_pub,
        };
        assert!(verify_ksrb_header_matches_challenge(&good_hdr, &chal).is_ok());

        let mut bad_nid = good_hdr;
        bad_nid.node_id[0] ^= 0xFF;
        assert!(verify_ksrb_header_matches_challenge(&bad_nid, &chal).is_err());

        let mut bad_fingerprint = good_hdr;
        bad_fingerprint.key_fp[0] ^= 0xFF;
        assert!(verify_ksrb_header_matches_challenge(&bad_fingerprint, &chal).is_err());

        let mut bad_epoch = good_hdr;
        bad_epoch.anchor_epoch = 2;
        assert!(verify_ksrb_header_matches_challenge(&bad_epoch, &chal).is_err());

        let mut bad_anchor_pub = good_hdr;
        bad_anchor_pub.r_pub[0] ^= 0xFF;
        assert!(verify_ksrb_header_matches_challenge(&bad_anchor_pub, &chal).is_err());
    }

    #[cfg(unix)]
    fn mock_server_accept_xx2(
        rdr: &mut BufReader<UnixStream>,
        wr: &mut UnixStream,
        radio_priv: [u8; 32],
        remote_bonded: bool,
    ) -> Option<CompanionSession> {
        let mut line = String::new();
        if rdr.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let xx1_hex = line.trim().strip_prefix("@KS XX1V2 ")?;
        let xx1 = decode_hex(xx1_hex).ok()?;
        let mut hs =
            CompanionHandshakeV2::new_responder(radio_priv, [0x77u8; 32], [0x88u8; 16]).ok()?;
        hs.read_msg1(&xx1).ok()?;
        let mut m2 = [0u8; 128];
        let m2_len = hs.write_msg2(&mut m2).ok()?;
        writeln!(wr, "@KS XX2V2 {}", encode_hex(m2.get(..m2_len)?)).ok()?;
        wr.flush().ok()?;

        line.clear();
        if rdr.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let xx3_hex = line.trim().strip_prefix("@KS XX3V2 ")?;
        let xx3 = decode_hex(xx3_hex).ok()?;
        let (mut sess, reveal) = hs.read_msg3(&xx3).ok()?;
        writeln!(
            wr,
            "@KS SASV2 {:06} {remote_bonded} {}",
            sess.sas_code(),
            encode_hex(&reveal)
        )
        .ok()?;
        wr.flush().ok()?;
        if !remote_bonded {
            writeln!(wr, "@KS AUTH_OK").ok()?;
            wr.flush().ok()?;
        }
        sess.set_authorized(true);
        Some(sess)
    }

    #[cfg(unix)]
    fn mock_server_recv_msg(
        rdr: &mut BufReader<UnixStream>,
        sess: &mut CompanionSession,
    ) -> Option<String> {
        let mut line = String::new();
        if rdr.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let ct_hex = line.trim().strip_prefix("@KS MSG ")?;
        let ct = decode_hex(ct_hex).ok()?;
        let mut pt = [0u8; kestrel_core::companion::COMPANION_MAX_FRAME_LEN];
        let n = sess.decrypt_message(&ct, &mut pt).ok()?;
        String::from_utf8(pt.get(..n)?.to_vec()).ok()
    }

    #[cfg(unix)]
    fn mock_server_send_msg(wr: &mut UnixStream, sess: &mut CompanionSession, reply: &str) {
        let mut ct = [0u8; kestrel_core::companion::COMPANION_MAX_FRAME_LEN];
        if let Ok(n) = sess.encrypt_message(reply.as_bytes(), &mut ct) {
            if let Some(sl) = ct.get(..n) {
                let _ = writeln!(wr, "@KS MSG {}", encode_hex(sl));
                let _ = wr.flush();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_v2b_enroll_fresh_and_ksrb_backup_round_trip() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_enroll_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let backup_p = dir.join("radio_backup.ksrb");
        let _ = fs::remove_file(&radios_p);
        let _ = fs::remove_file(&backup_p);

        let radio_priv = [0x42u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x24u8; 32];
        let nid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let digest = [0x5Au8; 32];

        let (client_sock, server_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));

        let server = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(server_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();

            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=UNSET txpwr=10 trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);

            let Some(commit_cmd) = mock_server_recv_msg(&mut rdr, &mut sess) else {
                return false;
            };
            let parts: Vec<&str> = commit_cmd.split_whitespace().collect();
            let [Some(&"enroll_commit"), Some(&"01"), Some(&rp_hex), Some(&pop_hex)] =
                [parts.first(), parts.get(1), parts.get(2), parts.get(3)]
            else {
                return false;
            };
            if parts.len() != 4 {
                return false;
            }
            let Ok(rp_vec) = decode_hex(rp_hex) else {
                return false;
            };
            let Ok(pop_vec) = decode_hex(pop_hex) else {
                return false;
            };
            let Ok(r_pub): Result<[u8; 32], _> = rp_vec.try_into() else {
                return false;
            };
            let Ok(pop_sig): Result<[u8; 64], _> = pop_vec.try_into() else {
                return false;
            };
            if verify_recovery_pop(&r_pub, sess.handshake_hash(), &pop_sig).is_err() {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ENROLL_OK bonded=true anchor=1 epoch=1");
            let _ = wr.flush();
            true
        });

        let Ok(mut c_wr) = client_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(client_sock);
        let hs_res = connect_with_boot_retry(&mut c_rdr, &mut c_wr, client_priv, None, false, None);
        assert!(hs_res.is_ok());
        if let Ok((mut sess, false)) = hs_res {
            let res = run_enroll_flow(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                &radios_p,
                "/dev/mock0",
                false,
                false,
                Some(&backup_p),
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "enroll failed: {res:?}");
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(server.join().ok(), Some(true));

        // Verify .ksrb backup exists, parses cleanly, and NEVER contains plaintext "KSRK1".
        let raw_backup = fs::read_to_string(&backup_p).unwrap_or_default();
        assert!(raw_backup.contains("-----BEGIN KESTREL RECOVERY BACKUP-----"));
        assert!(!raw_backup.contains("KSRK1"));
        let blob = load_ksrb_blob(&backup_p).ok();
        assert!(blob.is_some());
        if let Some(b) = blob {
            let hdr = parse_ksrb_header(&b).ok();
            assert!(hdr.is_some());
            if let Some(h) = hdr {
                assert_eq!(h.node_id, nid);
                assert_eq!(h.key_fp, radio_pub[..8]);
                assert_eq!(h.anchor_epoch, 1);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_v2b_recover_via_ksrb_and_reject_wrong_radio_before_proof() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_recover_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let _ = fs::remove_file(&radios_p);

        let radio_priv = [0x51u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x61u8; 32];
        let client_pub = x25519_pub_from_priv(&client_priv);
        let nid = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        let mut key_fp = [0u8; 8];
        key_fp.copy_from_slice(&radio_pub[..8]);
        let chal_bytes = [0x99u8; 16];
        let rec_entropy = [0x37u8; 16];
        let (_, r_pub) = derive_recovery_keypair(&rec_entropy);
        let pass = "abandon ability able about above absent absorb";

        let blob = wrap_recovery_backup(
            &rec_entropy,
            pass,
            KsrbKdfParams::FLOOR,
            [0x12u8; 16],
            [0x34u8; 12],
            2,
            nid,
            key_fp,
        )
        .ok();
        assert!(blob.is_some());
        let Some(blob) = blob else { return };

        // Case 1: Wrong-radio backup (epoch=2 vs radio epoch=5) MUST fail BEFORE sending RECOVER_PROOF.
        let (c1, s1) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s1.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c1.set_read_timeout(Some(Duration::from_secs(5)));
        let srv1 = std::thread::spawn(move || {
            let Ok(mut wr) = s1.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s1);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 5 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            // Client must abort without sending RECOVER_PROOF -> server reads EOF (0 bytes).
            line.clear();
            rdr.read_line(&mut line).unwrap_or(1) == 0
        });
        let Ok(mut c1_wr) = c1.try_clone() else {
            return;
        };
        let mut c1_rdr = BufReader::new(c1);
        let wrong_res = run_recover_flow(
            &mut c1_rdr,
            &mut c1_wr,
            client_priv,
            RecoverySecretInput::WrappedBackup {
                blob,
                passphrase: Zeroizing::new(pass.to_string()),
            },
            &radios_p,
            "/dev/mock1",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c1_rdr);
        drop(c1_wr);
        assert!(matches!(wrong_res, Err(ref e) if e.contains("epoch #2")));
        assert_eq!(srv1.join().ok(), Some(true));

        // Case 2: Valid .ksrb backup -> full RECOVER_INIT -> RECOVER_PROOF -> RECOVER_OK -> re-bond + rotation!
        let (c2, s2) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s2.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c2.set_read_timeout(Some(Duration::from_secs(5)));
        let srv2 = std::thread::spawn(move || {
            let Ok(mut wr) = s2.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s2);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            if line.trim() != format!("@KS RECOVER_INIT {}", encode_hex(&client_pub)) {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 2 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();

            line.clear();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            let Some(sig_hex) = line.trim().strip_prefix("@KS RECOVER_PROOF ") else {
                return false;
            };
            let Ok(sig_vec) = decode_hex(sig_hex) else {
                return false;
            };
            let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
                return false;
            };
            if verify_recovery_challenge(&r_pub, nid, &radio_pub, &chal_bytes, &client_pub, &sig)
                .is_err()
            {
                return false;
            }
            let _ = writeln!(wr, "@KS RECOVER_READY");
            let _ = writeln!(wr, "@KS RECOVER_OK");
            let _ = wr.flush();

            // Client immediately runs Noise_XX v2 re-bond + PINNED + recovery_set 01 rotation!
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            line.clear();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK slot=0");
            let _ = wr.flush();

            let Some(rot_cmd) = mock_server_recv_msg(&mut rdr, &mut sess) else {
                return false;
            };
            let parts: Vec<&str> = rot_cmd.split_whitespace().collect();
            let [Some(&"recovery_set"), Some(&"01"), Some(&rp_hex), Some(&pop_hex)] =
                [parts.first(), parts.get(1), parts.get(2), parts.get(3)]
            else {
                return false;
            };
            if parts.len() != 4 {
                return false;
            }
            let Ok(rp_v) = decode_hex(rp_hex) else {
                return false;
            };
            let Ok(new_rp): Result<[u8; 32], _> = rp_v.try_into() else {
                return false;
            };
            let Ok(pop_v) = decode_hex(pop_hex) else {
                return false;
            };
            let Ok(pop_sig): Result<[u8; 64], _> = pop_v.try_into() else {
                return false;
            };
            if verify_recovery_pop(&new_rp, sess.handshake_hash(), &pop_sig).is_err() {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS RECOVERY_OK epoch=3");
            let _ = wr.flush();
            true
        });

        let Ok(mut c2_wr) = c2.try_clone() else {
            return;
        };
        let mut c2_rdr = BufReader::new(c2);
        let ok_res = run_recover_flow(
            &mut c2_rdr,
            &mut c2_wr,
            client_priv,
            RecoverySecretInput::WrappedBackup {
                blob,
                passphrase: Zeroizing::new(pass.to_string()),
            },
            &radios_p,
            "/dev/mock1",
            None,
            None,
            true,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c2_rdr);
        drop(c2_wr);
        assert_eq!(ok_res.as_deref(), Ok("RECOVERY_OK epoch=3"));
        assert_eq!(srv2.join().ok(), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_v2b_d2_session_and_bonded_mgmt_and_wipe_unpin() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_mgmt_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let radio_priv = [0x71u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x81u8; 32];
        let _ = save_pinned_radio(&radios_p, "/dev/mock2", &radio_pub);

        let (c_sock, s_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let srv = std::thread::spawn(move || {
            let Ok(mut wr) = s_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, true) else {
                return false;
            };
            // 1. bond_list
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("bond_list") {
                return false;
            }
            mock_server_send_msg(
                &mut wr,
                &mut sess,
                "ok slots=1/4 0:1122334455667788:primary(self)",
            );
            // 2. bond_add
            let cmd_add = mock_server_recv_msg(&mut rdr, &mut sess).unwrap_or_default();
            if !cmd_add.starts_with("bond_add ") || !cmd_add.ends_with(" laptop") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS BOND_ADD_OK");
            let _ = wr.flush();
            // 3. session_add
            let cmd_sess = mock_server_recv_msg(&mut rdr, &mut sess).unwrap_or_default();
            if !cmd_sess.starts_with("session_add ") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS SESSION_ADD_OK");
            let _ = wr.flush();
            // 4. wipe
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("wipe") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS WIPE_OK");
            let _ = wr.flush();
            true
        });

        let Ok(mut c_wr) = c_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_sock);
        let hs = connect_with_boot_retry(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            Some(radio_pub),
            false,
            None,
        );
        assert!(hs.is_ok());
        if let Ok((mut sess, true)) = hs {
            let bl = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "bond-list",
                &[],
                &radios_p,
                "/dev/mock2",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(matches!(bl, Ok(ref s) if s.contains("slots=1/4")));

            let peer2 = encode_hex(&x25519_pub_from_priv(&[0x92u8; 32]));
            let ba = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "bond-add",
                &[peer2.clone(), "laptop".to_string()],
                &radios_p,
                "/dev/mock2",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert_eq!(ba.as_deref(), Ok("BOND_ADD_OK"));

            let sa = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "session-add",
                &[peer2],
                &radios_p,
                "/dev/mock2",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert_eq!(sa.as_deref(), Ok("SESSION_ADD_OK"));

            let wp = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "wipe",
                &[],
                &radios_p,
                "/dev/mock2",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert_eq!(wp.as_deref(), Ok("WIPE_OK"));
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(srv.join().ok(), Some(true));
        // Wipe removed `/dev/mock2` from `known_radios.txt`.
        assert_eq!(
            crate::lookup_pinned_radio(&radios_p, "/dev/mock2"),
            Ok(None)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn mock_v2b_enroll_non_fresh_factory_and_d2_session_guards() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_guards_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let _ = fs::remove_file(&radios_p);

        let radio_priv = [0x63u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x36u8; 32];
        let nid = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
        let digest = [0xC3u8; 32];

        // 1. D2 ephemeral session: `@KS PINNED session` -> `@KS PIN_OK persisted=false session=1`, zero pin written.
        let (c_s, s_s) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_s.set_read_timeout(Some(Duration::from_secs(5)));
        let srv_s = std::thread::spawn(move || {
            let Ok(mut wr) = s_s.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_s);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED session" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK persisted=false session=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("status") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok mode=ephemeral");
            true
        });
        let Ok(mut c_wr) = c_s.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_s);
        let hs = connect_with_boot_retry(&mut c_rdr, &mut c_wr, client_priv, None, false, None);
        assert!(hs.is_ok());
        if let Ok((mut sess, false)) = hs {
            assert!(await_physical_pairing(&mut c_rdr, &mut sess).is_ok());
            assert!(send_pinned_session(&mut c_rdr, &mut c_wr).is_ok());
            assert_eq!(
                send_encrypted_cmd(&mut c_rdr, &mut c_wr, &mut sess, "status").as_deref(),
                Ok("ok mode=ephemeral")
            );
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(srv_s.join().ok(), Some(true));
        assert!(
            !radios_p.exists(),
            "D2 session must never write known_radios.txt"
        );

        // 2. Non-fresh + factory_anchor=1:
        //    (a) no_recovery=true -> fails closed (`factory_anchor_must_rotate`),
        //    (b) accept_existing=false -> fails closed (`not_factory_fresh`),
        //    (c) accept_existing=true -> echoes exact `accept_existing <64hex trust_digest>` and succeeds!
        for (no_rec, accept_ex, expect_ok) in [
            (true, true, false),
            (false, false, false),
            (false, true, true),
        ] {
            let (c_e, s_e) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
            let _ = s_e.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = c_e.set_read_timeout(Some(Duration::from_secs(5)));
            let srv_e = std::thread::spawn(move || {
                let Ok(mut wr) = s_e.try_clone() else {
                    return false;
                };
                let mut rdr = BufReader::new(s_e);
                let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
                else {
                    return false;
                };
                let mut line = String::new();
                if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                    return false;
                }
                let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
                let _ = wr.flush();
                if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                    return false;
                }
                let st_reply = format!(
                    "ok enrolled_before=1 fresh=0 factory_anchor=1 anchor_epoch=0 local_confirm=1 node_id={} key_fp={} role=client pins=1 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=US915 txpwr=10 trust_digest={}",
                    encode_hex(&nid),
                    encode_hex(&radio_pub[..8]),
                    encode_hex(&digest)
                );
                mock_server_send_msg(&mut wr, &mut sess, &st_reply);
                if !expect_ok {
                    return mock_server_recv_msg(&mut rdr, &mut sess).is_none();
                }
                let Some(commit_cmd) = mock_server_recv_msg(&mut rdr, &mut sess) else {
                    return false;
                };
                let want_tail = format!(" accept_existing {}", encode_hex(&digest));
                if !commit_cmd.starts_with("enroll_commit 01 ") || !commit_cmd.ends_with(&want_tail)
                {
                    return false;
                }
                mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS ENROLL_OK bonded=true anchor=1 epoch=1");
                let _ = wr.flush();
                true
            });
            let Ok(mut ce_wr) = c_e.try_clone() else {
                return;
            };
            let mut ce_rdr = BufReader::new(c_e);
            let hs_e =
                connect_with_boot_retry(&mut ce_rdr, &mut ce_wr, client_priv, None, false, None);
            assert!(hs_e.is_ok());
            if let Ok((mut sess, false)) = hs_e {
                let res = run_enroll_flow(
                    &mut ce_rdr,
                    &mut ce_wr,
                    &mut sess,
                    &radios_p,
                    "/dev/mock3",
                    no_rec,
                    accept_ex,
                    None,
                    KsrbKdfParams::FLOOR,
                    true,
                );
                assert_eq!(
                    res.is_ok(),
                    expect_ok,
                    "case ({no_rec},{accept_ex}) => {res:?}"
                );
            }
            drop(ce_rdr);
            drop(ce_wr);
            assert_eq!(srv_e.join().ok(), Some(true));
        }

        // 3. Paper KSRK1 recovery on factory-anchored radio (epoch=0) -> rejects wrong KSRK1 before proof,
        //    and valid KSRK1 completes RECOVER -> mandatory rotation enroll_commit 01!
        let rec_ent = [0x7Bu8; 16];
        let (_, r_pub) = derive_recovery_keypair(&rec_ent);
        let wrong_ent = [0x7Cu8; 16];
        let chal_bytes = [0x55u8; 16];

        let (c_w, s_w) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_w.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_w.set_read_timeout(Some(Duration::from_secs(5)));
        let srv_w = std::thread::spawn(move || {
            let Ok(mut wr) = s_w.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_w);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 0 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            rdr.read_line(&mut line).unwrap_or(1) == 0
        });
        let Ok(mut cw_wr) = c_w.try_clone() else {
            return;
        };
        let mut cw_rdr = BufReader::new(c_w);
        let bad_paper = run_recover_flow(
            &mut cw_rdr,
            &mut cw_wr,
            client_priv,
            RecoverySecretInput::PaperEntropy(Zeroizing::new(wrong_ent)),
            &radios_p,
            "/dev/mock3",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(cw_rdr);
        drop(cw_wr);
        assert!(matches!(bad_paper, Err(ref e) if e.contains("does not match")));
        assert_eq!(srv_w.join().ok(), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    // --- PR 2b-ii first-pass audit probes (neon-2): C06, C07, C11, C12, C15, C16, C19 ---

    #[test]
    fn probe_pr2bii_typeback_rejects_non_canonical_ksrk1_length() {
        // Kills C06: canonical_ksrk1 shorter than 45 chars must always return false.
        assert!(!verify_ksrk1_typeback("AAAA-BBBB", "AAAA-BBBB"));
        assert!(!verify_ksrk1_typeback("KSRK1-AAAA-BBBB", "AAAA-BBBB"));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn probe_pr2bii_enroll_rejects_no_local_confirm_and_persists_pin_on_ok() {
        // Kills C07 (local_confirm=0 guard) and C11 (save_pinned_radio after ENROLL_OK).
        let dir =
            std::env::temp_dir().join(format!("kestrel_v2b_p_c07_c11_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let _ = fs::remove_file(&radios_p);

        let radio_priv = [0x44u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x22u8; 32];
        let nid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let digest = [0x5Au8; 32];

        // Part 1 (C07): local_confirm=0 aborts BEFORE issuing enroll_commit.
        let (c1, s1) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s1.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c1.set_read_timeout(Some(Duration::from_secs(5)));
        let srv1 = std::thread::spawn(move || {
            let Ok(mut wr) = s1.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s1);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=0 node_id={} key_fp={} trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);
            // Client must abort without sending enroll_commit.
            mock_server_recv_msg(&mut rdr, &mut sess).is_none()
        });
        let Ok(mut c1_wr) = c1.try_clone() else {
            return;
        };
        let mut c1_rdr = BufReader::new(c1);
        let hs1 = connect_with_boot_retry(&mut c1_rdr, &mut c1_wr, client_priv, None, false, None);
        assert!(hs1.is_ok());
        if let Ok((mut sess, false)) = hs1 {
            let res = run_enroll_flow(
                &mut c1_rdr,
                &mut c1_wr,
                &mut sess,
                &radios_p,
                "/dev/mock_p1",
                true,
                false,
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(matches!(res, Err(ref e) if e.contains("no_safe_confirm_hw")));
        }
        drop(c1_rdr);
        drop(c1_wr);
        assert_eq!(srv1.join().ok(), Some(true));
        assert!(!radios_p.exists());

        // Part 2 (C11): successful enroll MUST persist radio_pub in known_radios.txt.
        let (c2, s2) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s2.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c2.set_read_timeout(Some(Duration::from_secs(5)));
        let srv2 = std::thread::spawn(move || {
            let Ok(mut wr) = s2.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s2);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 node_id={} key_fp={} trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_commit 00") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ENROLL_OK bonded=true anchor=0 epoch=0");
            let _ = wr.flush();
            true
        });
        let Ok(mut c2_wr) = c2.try_clone() else {
            return;
        };
        let mut c2_rdr = BufReader::new(c2);
        let hs2 = connect_with_boot_retry(&mut c2_rdr, &mut c2_wr, client_priv, None, false, None);
        assert!(hs2.is_ok());
        if let Ok((mut sess, false)) = hs2 {
            let res = run_enroll_flow(
                &mut c2_rdr,
                &mut c2_wr,
                &mut sess,
                &radios_p,
                "/dev/mock_p1",
                true,
                false,
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok());
        }
        drop(c2_rdr);
        drop(c2_wr);
        assert_eq!(srv2.join().ok(), Some(true));
        assert_eq!(
            crate::lookup_pinned_radio(&radios_p, "/dev/mock_p1"),
            Ok(Some(radio_pub))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn probe_pr2bii_recover_expect_radio_factory_rotation_and_owner_pin() {
        // Kills C12 (expect_radio mismatch), C15 (epoch==0 mandatory factory rotation),
        // and C19 (owner recovery persists pinned radio).
        let dir =
            std::env::temp_dir().join(format!("kestrel_v2b_p_c12_c15_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let _ = fs::remove_file(&radios_p);

        let radio_priv = [0x53u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x63u8; 32];
        let client_pub = x25519_pub_from_priv(&client_priv);
        let nid = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        let digest = [0xA5u8; 32];
        let chal_bytes = [0x88u8; 16];
        let rec_ent = [0x39u8; 16];
        let (_, r_pub) = derive_recovery_keypair(&rec_ent);

        // Part 1 (C12): mismatched expect_radio aborts BEFORE sending RECOVER_PROOF.
        let (c1, s1) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s1.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c1.set_read_timeout(Some(Duration::from_secs(5)));
        let srv1 = std::thread::spawn(move || {
            let Ok(mut wr) = s1.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s1);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 2 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            rdr.read_line(&mut line).unwrap_or(1) == 0
        });
        let Ok(mut c1_wr) = c1.try_clone() else {
            return;
        };
        let mut c1_rdr = BufReader::new(c1);
        let res1 = run_recover_flow(
            &mut c1_rdr,
            &mut c1_wr,
            client_priv,
            RecoverySecretInput::PaperEntropy(Zeroizing::new(rec_ent)),
            &radios_p,
            "/dev/mock_p2",
            Some("0000000000000000"),
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c1_rdr);
        drop(c1_wr);
        assert!(matches!(res1, Err(ref e) if e.contains("FINGERPRINT MISMATCH")));
        assert_eq!(srv1.join().ok(), Some(true));

        // Part 2 (C15): factory-anchored (epoch=0) recovery MUST enter `@KS PINNED enroll` + `enroll_commit 01`.
        let (c2, s2) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s2.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c2.set_read_timeout(Some(Duration::from_secs(5)));
        let srv2 = std::thread::spawn(move || {
            let Ok(mut wr) = s2.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s2);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 0 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            if rdr.read_line(&mut line).is_err() || !line.starts_with("@KS RECOVER_PROOF ") {
                return false;
            }
            let _ = writeln!(wr, "@KS RECOVER_READY");
            let _ = writeln!(wr, "@KS RECOVER_OK");
            let _ = wr.flush();

            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            line.clear();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=1 fresh=0 factory_anchor=1 anchor_epoch=0 local_confirm=1 node_id={} key_fp={} trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);
            let Some(commit_cmd) = mock_server_recv_msg(&mut rdr, &mut sess) else {
                return false;
            };
            if !commit_cmd.starts_with("enroll_commit 01 ") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ENROLL_OK bonded=true anchor=1 epoch=1");
            let _ = wr.flush();
            true
        });
        let Ok(mut c2_wr) = c2.try_clone() else {
            return;
        };
        let mut c2_rdr = BufReader::new(c2);
        let res2 = run_recover_flow(
            &mut c2_rdr,
            &mut c2_wr,
            client_priv,
            RecoverySecretInput::PaperEntropy(Zeroizing::new(rec_ent)),
            &radios_p,
            "/dev/mock_p2_fac",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c2_rdr);
        drop(c2_wr);
        assert_eq!(
            res2.as_deref(),
            Ok("ENROLL_OK bonded=true anchor=1 epoch=1")
        );
        assert_eq!(srv2.join().ok(), Some(true));

        // Part 3 (C19): owner-anchored (epoch=2, no rotation) recovery MUST persist pinned radio.
        let (c3, s3) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s3.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c3.set_read_timeout(Some(Duration::from_secs(5)));
        let srv3 = std::thread::spawn(move || {
            let Ok(mut wr) = s3.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s3);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err()
                || line.trim() != format!("@KS RECOVER_INIT {}", encode_hex(&client_pub))
            {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 2 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            if rdr.read_line(&mut line).is_err() || !line.starts_with("@KS RECOVER_PROOF ") {
                return false;
            }
            let _ = writeln!(wr, "@KS RECOVER_READY");
            let _ = writeln!(wr, "@KS RECOVER_OK");
            let _ = wr.flush();
            let Some(_sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false) else {
                return false;
            };
            line.clear();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK slot=0");
            let _ = wr.flush();
            true
        });
        let Ok(mut c3_wr) = c3.try_clone() else {
            return;
        };
        let mut c3_rdr = BufReader::new(c3);
        let res3 = run_recover_flow(
            &mut c3_rdr,
            &mut c3_wr,
            client_priv,
            RecoverySecretInput::PaperEntropy(Zeroizing::new(rec_ent)),
            &radios_p,
            "/dev/mock_p2_own",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c3_rdr);
        drop(c3_wr);
        assert_eq!(res3.as_deref(), Ok("RECOVER_OK"));
        assert_eq!(srv3.join().ok(), Some(true));
        assert_eq!(
            crate::lookup_pinned_radio(&radios_p, "/dev/mock_p2_own"),
            Ok(Some(radio_pub))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn probe_pr2bii_bond_add_rejects_invalid_slot_label() {
        // Kills C16: invalid label (spaces or >16 chars) rejected before sending bond_add.
        let (c_sock, s_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let radio_priv = [0x73u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x83u8; 32];
        let srv = std::thread::spawn(move || {
            let Ok(mut wr) = s_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, true) else {
                return false;
            };
            // Client must reject bad label locally and never send bond_add.
            mock_server_recv_msg(&mut rdr, &mut sess).is_none()
        });
        let Ok(mut c_wr) = c_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_sock);
        let hs = connect_with_boot_retry(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            Some(radio_pub),
            false,
            None,
        );
        assert!(hs.is_ok());
        if let Ok((mut sess, true)) = hs {
            let peer2 = encode_hex(&x25519_pub_from_priv(&[0x93u8; 32]));
            let bad = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "bond-add",
                &[peer2, "bad label with spaces".to_string()],
                Path::new("/tmp/unused_radios"),
                "/dev/mock_lbl",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(matches!(bad, Err(ref e) if e.contains("invalid slot label")));
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(srv.join().ok(), Some(true));
    }

    // --- PR 2b-ii audit-delta regressions: C01 (SF-5), MF-2, SF-2, SF-4 ---

    struct ZeroRng;
    impl CryptoRng for ZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), kestrel_hal::RngError> {
            for b in dest {
                *b = 0;
            }
            Ok(())
        }
    }

    struct NonZeroRng;
    impl CryptoRng for NonZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), kestrel_hal::RngError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn pr2bii_sf5_fill_nonzero_rng_kills_c01_zero_guard() {
        let mut z = ZeroRng;
        assert!(fill_nonzero_rng::<32, _>(&mut z).is_err());
        let mut ok = NonZeroRng;
        let out = fill_nonzero_rng::<32, _>(&mut ok);
        assert!(out.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn pr2bii_mf2_unpair_rejects_positional_slot_arg() {
        let (c_sock, s_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let radio_priv = [0x74u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x84u8; 32];
        let srv = std::thread::spawn(move || {
            let Ok(mut wr) = s_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, true) else {
                return false;
            };
            // Client must reject `unpair 1` locally without sending any command.
            mock_server_recv_msg(&mut rdr, &mut sess).is_none()
        });
        let Ok(mut c_wr) = c_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_sock);
        let hs = connect_with_boot_retry(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            Some(radio_pub),
            false,
            None,
        );
        assert!(hs.is_ok());
        if let Ok((mut sess, true)) = hs {
            let err = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "unpair",
                &["1".to_string()],
                Path::new("/tmp/unused_radios"),
                "/dev/mock_unpair",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(matches!(err, Err(ref e) if e.contains("bond-revoke")));
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(srv.join().ok(), Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn pr2bii_sf2_k1_k2_staged_backup_test_open_and_atomic_commit() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("kestrel_v2b_sf2_k1_k2_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let ksrb_p = dir.join("existing.ksrb");
        let radios_p = dir.join("known_radios.txt");

        // Pre-create with permissive 0644 mode and sentinel old backup content.
        assert!(fs::write(&ksrb_p, "OLD-ANCHOR-BACKUP-DO-NOT-CLOBBER").is_ok());
        assert!(fs::set_permissions(&ksrb_p, fs::Permissions::from_mode(0o644)).is_ok());
        assert!(fs::write(&radios_p, "/dev/p1 1111\n/dev/p2 2222\n").is_ok());
        assert!(fs::set_permissions(&radios_p, fs::Permissions::from_mode(0o644)).is_ok());

        // SF-2: remove_pinned_radio tightens existing 0644 known_radios.txt to 0600.
        assert!(remove_pinned_radio(&radios_p, "/dev/p1").is_ok());
        let m_radios = fs::metadata(&radios_p).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(m_radios.ok(), Some(0o600));

        // Build a real armored .ksrb payload to test K-1 (test-open) + K-2 (staged commit/drop).
        let ent = [0x42u8; 16];
        let (_, r_pub) = derive_recovery_keypair(&ent);
        let blob = wrap_recovery_backup(
            &ent,
            "abandon ability able about above absent absorb",
            KsrbKdfParams::FLOOR,
            [0x11u8; 16],
            [0x22u8; 12],
            2,
            [0x01u8; 8],
            [0x02u8; 8],
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let armored = encode_ksrb_armor(&blob, None)
            .ok()
            .unwrap_or_else(|| unreachable!());

        // K-2 (abort path): stage -> verify test-open (K-1) -> drop WITHOUT commit ->
        // original backup MUST remain untouched and temp file MUST be deleted!
        let tmp_copy = {
            let staged = write_staged_ksrb_0600(&ksrb_p, &armored)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let tmp_mode = fs::metadata(&staged.tmp_path).map(|m| m.permissions().mode() & 0o777);
            assert_eq!(tmp_mode.ok(), Some(0o600));
            assert!(test_open_staged_ksrb(
                &staged.tmp_path,
                "abandon ability able about above absent absorb",
                &ent,
                &r_pub,
            )
            .is_ok());
            // K-1 negative checks: wrong passphrase or wrong expected entropy must fail test-open!
            assert!(
                test_open_staged_ksrb(&staged.tmp_path, "wrong passphrase", &ent, &r_pub).is_err()
            );
            let mut wrong_ent = ent;
            wrong_ent[0] ^= 0xFF;
            assert!(test_open_staged_ksrb(
                &staged.tmp_path,
                "abandon ability able about above absent absorb",
                &wrong_ent,
                &r_pub,
            )
            .is_err());
            staged.tmp_path.clone()
        };
        assert!(
            !tmp_copy.exists(),
            "dropped staged .ksrb temp must be cleaned up"
        );
        assert_eq!(
            fs::read_to_string(&ksrb_p).ok().as_deref(),
            Some("OLD-ANCHOR-BACKUP-DO-NOT-CLOBBER"),
            "aborted rotation must NEVER overwrite pre-existing .ksrb backup"
        );

        // K-2 (commit path): stage -> commit() -> atomically replaces target with 0600 file!
        let staged2 = write_staged_ksrb_0600(&ksrb_p, &armored)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(staged2.commit().is_ok());
        assert_eq!(
            fs::metadata(&ksrb_p)
                .map(|m| m.permissions().mode() & 0o777)
                .ok(),
            Some(0o600)
        );
        assert_eq!(load_ksrb_blob(&ksrb_p).ok(), Some(blob));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pr2bii_k3_preunwrap_ksrb_before_recover_init_verifies_header_without_kdf_in_window() {
        let dir =
            std::env::temp_dir().join(format!("kestrel_v2b_k3_preunwrap_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let ksrb_p = dir.join("backup.ksrb");
        let radios_p = dir.join("known_radios.txt");

        let radio_priv = [0x58u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x68u8; 32];
        let nid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let chal_bytes = [0x77u8; 16];
        let rec_ent = [0x49u8; 16];
        let (_, r_pub) = derive_recovery_keypair(&rec_ent);

        let key_fp: [u8; 8] = radio_pub[..8].try_into().unwrap_or([0u8; 8]);
        let blob = wrap_recovery_backup(
            &rec_ent,
            "abandon ability able about above absent absorb",
            KsrbKdfParams::FLOOR,
            [0x31u8; 16],
            [0x32u8; 12],
            3,
            nid,
            key_fp,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let armored = encode_ksrb_armor(&blob, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(fs::write(&ksrb_p, &armored).is_ok());

        // K-3: Unwrap BEFORE opening serial / sending RECOVER_INIT.
        let pre = preunwrap_ksrb_backup(&ksrb_p, "abandon ability able about above absent absorb")
            .ok()
            .unwrap_or_else(|| unreachable!());

        let (c_sock, s_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let srv = std::thread::spawn(move || {
            let Ok(mut wr) = s_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_sock);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || !line.starts_with("@KS RECOVER_INIT ") {
                return false;
            }
            // Interleave async noise before RECOVER_CHAL and RECOVER_READY (also exercises SF-4).
            let _ = writeln!(wr, "@KS BR_UP slot=0");
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 3 {}",
                encode_hex(&chal_bytes),
                encode_hex(&nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            if rdr.read_line(&mut line).is_err() || !line.starts_with("@KS RECOVER_PROOF ") {
                return false;
            }
            let _ = writeln!(wr, "@KS BR_UP slot=0");
            let _ = writeln!(wr, "@KS RECOVER_READY");
            let _ = writeln!(wr, "@KS RECOVER_OK");
            let _ = wr.flush();
            let Some(_sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false) else {
                return false;
            };
            line.clear();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK slot=0");
            let _ = wr.flush();
            true
        });
        let Ok(mut c_wr) = c_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_sock);
        let res = run_recover_flow(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            pre,
            &radios_p,
            "/dev/mock_k3",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(res.as_deref(), Ok("RECOVER_OK"));
        assert_eq!(srv.join().ok(), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pr2bii_d04_preunwrap_mismatched_header_aborts_before_recover_proof() {
        // Kills D04: PreUnwrappedBackup whose header does NOT match RECOVER_CHAL
        // (wrong node_id) MUST abort BEFORE sending RECOVER_PROOF.
        let dir =
            std::env::temp_dir().join(format!("kestrel_v2b_d04_preunwrap_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let ksrb_p = dir.join("backup.ksrb");
        let radios_p = dir.join("known_radios.txt");

        let radio_priv = [0x59u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x69u8; 32];
        let nid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let wrong_nid = [0x99u8; 8];
        let chal_bytes = [0x78u8; 16];
        let rec_ent = [0x4Au8; 16];
        let (_, r_pub) = derive_recovery_keypair(&rec_ent);

        let key_fp: [u8; 8] = radio_pub[..8].try_into().unwrap_or([0u8; 8]);
        let blob = wrap_recovery_backup(
            &rec_ent,
            "abandon ability able about above absent absorb",
            KsrbKdfParams::FLOOR,
            [0x33u8; 16],
            [0x34u8; 12],
            3,
            nid,
            key_fp,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let armored = encode_ksrb_armor(&blob, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert!(fs::write(&ksrb_p, &armored).is_ok());

        let pre_bad =
            preunwrap_ksrb_backup(&ksrb_p, "abandon ability able about above absent absorb")
                .ok()
                .unwrap_or_else(|| unreachable!());
        let (cli_sock, srv_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = srv_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = cli_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let srv_bad = std::thread::spawn(move || {
            let Ok(mut wr) = srv_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(srv_sock);
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || !line.starts_with("@KS RECOVER_INIT ") {
                return false;
            }
            let _ = writeln!(
                wr,
                "@KS RECOVER_CHAL {} {} {} 3 {}",
                encode_hex(&chal_bytes),
                encode_hex(&wrong_nid),
                encode_hex(&radio_pub),
                encode_hex(&r_pub)
            );
            let _ = wr.flush();
            line.clear();
            // Client must abort without sending RECOVER_PROOF.
            rdr.read_line(&mut line).unwrap_or(1) == 0
        });
        let Ok(mut cli_wr) = cli_sock.try_clone() else {
            return;
        };
        let mut cli_rdr = BufReader::new(cli_sock);
        let res_bad = run_recover_flow(
            &mut cli_rdr,
            &mut cli_wr,
            client_priv,
            pre_bad,
            &radios_p,
            "/dev/mock_k3_bad",
            None,
            None,
            false,
            KsrbKdfParams::FLOOR,
            true,
        );
        drop(cli_rdr);
        drop(cli_wr);
        assert!(matches!(res_bad, Err(ref e) if e.contains("does not match")));
        assert_eq!(srv_bad.join().ok(), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pr2bii_sf4_read_ks_expected_line_skips_unrelated_async_events() {
        let mut cursor =
            io::Cursor::new(b"[KESTREL] noise\n@KS BR_UP slot=0\n@KS RECOVER_READY\n".as_slice());
        let got = read_ks_expected_line(&mut cursor, "RECOVER_READY", 2, "RECOVER_PROOF");
        assert_eq!(got.as_deref(), Ok("RECOVER_READY"));
    }

    /// Audit probe (kills mutant V02, K-2): when the radio rejects `enroll_commit` after
    /// `confirm_on_device`, an existing backup at `--backup-out` is left byte-for-byte untouched
    /// and no staged temp file is left behind.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn probe_pr2bii_k2_rejected_commit_never_touches_existing_backup() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_k2probe_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let backup_p = dir.join("radio_backup.ksrb");
        let _ = fs::remove_file(&radios_p);
        assert!(fs::write(&backup_p, "OLD-ANCHOR-BACKUP-DO-NOT-CLOBBER").is_ok());

        let radio_priv = [0x42u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x24u8; 32];
        let nid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let digest = [0x5Au8; 32];

        let (client_sock, server_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));

        let server = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(server_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();

            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 companion_locked=0 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=UNSET txpwr=10 trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);

            let Some(commit_cmd) = mock_server_recv_msg(&mut rdr, &mut sess) else {
                return false;
            };
            let parts: Vec<&str> = commit_cmd.split_whitespace().collect();
            let [Some(&"enroll_commit"), Some(&"01"), Some(&rp_hex), Some(&pop_hex)] =
                [parts.first(), parts.get(1), parts.get(2), parts.get(3)]
            else {
                return false;
            };
            if parts.len() != 4 {
                return false;
            }
            let Ok(rp_vec) = decode_hex(rp_hex) else {
                return false;
            };
            let Ok(pop_vec) = decode_hex(pop_hex) else {
                return false;
            };
            let Ok(r_pub): Result<[u8; 32], _> = rp_vec.try_into() else {
                return false;
            };
            let Ok(pop_sig): Result<[u8; 64], _> = pop_vec.try_into() else {
                return false;
            };
            if verify_recovery_pop(&r_pub, sess.handshake_hash(), &pop_sig).is_err() {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ERR action_rejected");
            let _ = wr.flush();
            true
        });

        let Ok(mut c_wr) = client_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(client_sock);
        let hs_res = connect_with_boot_retry(&mut c_rdr, &mut c_wr, client_priv, None, false, None);
        assert!(hs_res.is_ok());
        if let Ok((mut sess, false)) = hs_res {
            let res = run_enroll_flow(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                &radios_p,
                "/dev/mock0",
                false,
                false,
                Some(&backup_p),
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(
                res.is_err(),
                "a rejected enroll_commit must fail the flow: {res:?}"
            );
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(server.join().ok(), Some(true));

        assert_eq!(
            fs::read_to_string(&backup_p).ok().as_deref(),
            Some("OLD-ANCHOR-BACKUP-DO-NOT-CLOBBER"),
            "K-2: the existing backup must survive a rejected commit"
        );
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".tmp."))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "staged temp file left behind: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// R2-1: `run_enroll_flow` commits the staged `.ksrb` IMMEDIATELY after `ENROLL_OK`, BEFORE
    /// `save_pinned_radio`, so a `known_radios.txt` write error never destroys the backup.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn pr2biii_r2_1_enroll_commits_backup_before_save_pinned_radio_failure() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_r2_1_pin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        // Make `radios_p` a directory so `save_pinned_radio` fails with EISDIR!
        let radios_dir = dir.join("known_radios_is_a_dir");
        assert!(fs::create_dir_all(&radios_dir).is_ok());
        let backup_p = dir.join("committed_backup.ksrb");

        let radio_priv = [0x43u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x25u8; 32];
        let nid = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        let digest = [0x5Bu8; 32];

        let (client_sock, server_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));

        let server = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(server_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 companion_locked=0 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=UNSET txpwr=10 trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);
            if mock_server_recv_msg(&mut rdr, &mut sess).is_none() {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ENROLL_OK bonded=true anchor=1 epoch=1");
            let _ = wr.flush();
            true
        });

        let Ok(mut c_wr) = client_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(client_sock);
        let hs_res = connect_with_boot_retry(&mut c_rdr, &mut c_wr, client_priv, None, false, None);
        assert!(hs_res.is_ok());
        if let Ok((mut sess, false)) = hs_res {
            let res = run_enroll_flow(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                &radios_dir,
                "/dev/mock_r2_1",
                false,
                false,
                Some(&backup_p),
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(
                matches!(res, Err(ref e) if e.contains("write known_radios")),
                "expected save_pinned_radio error, got: {res:?}"
            );
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(server.join().ok(), Some(true));
        // Backup MUST already be committed on disk despite `save_pinned_radio` failing!
        assert!(
            load_ksrb_blob(&backup_p).is_ok(),
            "R2-1: staged backup must be committed right after ENROLL_OK before save_pinned_radio"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// R2-1: on an unknown-outcome I/O error AFTER `ok confirm_on_device` (not an explicit device
    /// `@KS ERR`), keep the encrypted `0600` staged `.ksrb` file on disk, report its path, and
    /// leave any pre-existing `--backup-out` untouched.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn pr2biii_r2_1_unknown_outcome_preserves_staged_backup_and_reports_path() {
        struct FailAfterNLines<R> {
            inner: R,
            fail_on_call: usize,
            calls: usize,
        }
        impl<R: BufRead> io::Read for FailAfterNLines<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }
        impl<R: BufRead> BufRead for FailAfterNLines<R> {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                self.inner.fill_buf()
            }
            fn consume(&mut self, amt: usize) {
                self.inner.consume(amt);
            }
            fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
                self.calls += 1;
                if self.calls >= self.fail_on_call {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "usb serial disconnected after confirm",
                    ));
                }
                self.inner.read_line(buf)
            }
        }

        let dir = std::env::temp_dir().join(format!("kestrel_v2b_r2_1_io_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let backup_p = dir.join("existing.ksrb");
        assert!(fs::write(&backup_p, "OLD-BACKUP-STAYS-INTACT").is_ok());

        let radio_priv = [0x44u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x26u8; 32];
        let nid = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
        let digest = [0x5Cu8; 32];

        let (client_sock, server_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));

        let server = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(server_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, false)
            else {
                return false;
            };
            let mut line = String::new();
            if rdr.read_line(&mut line).is_err() || line.trim() != "@KS PINNED enroll" {
                return false;
            }
            let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
            let _ = wr.flush();
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("enroll_status") {
                return false;
            }
            let st_reply = format!(
                "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 companion_locked=0 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=UNSET txpwr=10 trust_digest={}",
                encode_hex(&nid),
                encode_hex(&radio_pub[..8]),
                encode_hex(&digest)
            );
            mock_server_send_msg(&mut wr, &mut sess, &st_reply);
            if mock_server_recv_msg(&mut rdr, &mut sess).is_none() {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            true
        });

        let Ok(mut c_wr) = client_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(client_sock);
        let hs_res = connect_with_boot_retry(&mut c_rdr, &mut c_wr, client_priv, None, false, None);
        assert!(hs_res.is_ok());
        if let Ok((mut sess, false)) = hs_res {
            // Calls inside `run_enroll_flow`:
            // 1: `@KS AUTH_OK`
            // 2: `@KS PIN_OK enrolling=1`
            // 3: `enroll_status` reply
            // 4: `enroll_commit` `ok confirm_on_device` reply
            // 5: `await_physical_action_classified` -> inject BrokenPipe!
            let mut flaky = FailAfterNLines {
                inner: c_rdr,
                fail_on_call: 5,
                calls: 0,
            };
            let res = run_enroll_flow(
                &mut flaky,
                &mut c_wr,
                &mut sess,
                &radios_p,
                "/dev/mock_r2_1_io",
                false,
                false,
                Some(&backup_p),
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(
                matches!(res, Err(ref e) if e.contains("staged 0600 backup preserved at") && e.contains(".tmp.")),
                "R2-1: unknown outcome must report preserved staged path, got: {res:?}"
            );
        }
        drop(c_wr);
        assert_eq!(server.join().ok(), Some(true));
        // Pre-existing backup untouched AND staged `.tmp.*` file preserved & valid on disk!
        assert_eq!(
            fs::read_to_string(&backup_p).ok().as_deref(),
            Some("OLD-BACKUP-STAYS-INTACT")
        );
        let preserved: Vec<std::path::PathBuf> = fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| p.to_string_lossy().contains(".tmp."))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            preserved.len(),
            1,
            "R2-1: exactly one preserved staged .ksrb must exist: {preserved:?}"
        );
        assert!(preserved.first().is_some_and(|p| load_ksrb_blob(p).is_ok()));
        let _ = fs::remove_dir_all(&dir);
    }

    /// V01 seam: unified `stage_and_verify_ksrb_with_check` fails loudly and unlinks its temp file
    /// if the mandatory on-disk test-open passphrase does not match.
    #[test]
    fn pr2biii_v01_stage_and_verify_fails_on_test_open_mismatch_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_v01_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let out_p = dir.join("v01.ksrb");
        let entropy = [0x77u8; 16];
        let (_, r_pub) = derive_recovery_keypair(&entropy);

        let err = stage_and_verify_ksrb_with_check(
            &out_p,
            &entropy,
            &r_pub,
            "correct horse battery staple",
            "wrong passphrase for test-open",
            KsrbKdfParams::FLOOR,
            [0x11u8; 16],
            [0x22u8; 12],
            1,
            [0x33u8; 8],
            [0x44u8; 8],
        );
        assert!(
            matches!(err, Err(ref e) if e.contains("test-open unwrap failed")),
            "V01 seam must fail when test-open fails: {:?}",
            err.err()
        );
        assert!(!out_p.exists());
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "V01 failed test-open must leave no temp files: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// PR 2b-iii: CLI `companion-lock` subcommand rejects stray args and completes physical confirm.
    #[test]
    fn pr2biii_companion_lock_cli_subcommand_flow() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_lock_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");
        let radio_priv = [0x45u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x27u8; 32];

        let (client_sock, server_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = server_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client_sock.set_read_timeout(Some(Duration::from_secs(5)));

        let server = std::thread::spawn(move || {
            let Ok(mut wr) = server_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(server_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, true) else {
                return false;
            };
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("companion_lock") {
                return false;
            }
            mock_server_send_msg(&mut wr, &mut sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS COMPANION_LOCKED");
            let _ = wr.flush();
            true
        });

        let Ok(mut c_wr) = client_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(client_sock);
        let hs_res = connect_with_boot_retry(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            Some(radio_pub),
            true,
            None,
        );
        assert!(hs_res.is_ok());
        if let Ok((mut sess, true)) = hs_res {
            let bad = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "companion-lock",
                &["extra".to_string()],
                &radios_p,
                "/dev/mock_lock",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(matches!(bad, Err(ref e) if e.contains("no arguments")));

            let ok = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "companion-lock",
                &[],
                &radios_p,
                "/dev/mock_lock",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert_eq!(ok.as_deref(), Ok("COMPANION_LOCKED"));
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(server.join().ok(), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Audit probe (2b-iii): firmware `COMPANION_REPLY_BUF_LEN` is now 544 B (worst-case `status`
    /// grew past 512 B with `companion_locked=`), so the CLI must decrypt a full-length reply.
    #[cfg(unix)]
    #[test]
    fn probe_pr2biii_cli_accepts_full_length_companion_reply() {
        let (c_sock, s_sock) = UnixStream::pair().ok().unwrap_or_else(|| unreachable!());
        let _ = s_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = c_sock.set_read_timeout(Some(Duration::from_secs(5)));
        let radio_priv = [0x75u8; 32];
        let radio_pub = x25519_pub_from_priv(&radio_priv);
        let client_priv = [0x85u8; 32];
        let long_reply = format!("ok slots=1/4 {}", "x".repeat(544 - 13));
        assert_eq!(long_reply.len(), 544);
        let expected = long_reply.clone();
        let srv = std::thread::spawn(move || {
            let Ok(mut wr) = s_sock.try_clone() else {
                return false;
            };
            let mut rdr = BufReader::new(s_sock);
            let Some(mut sess) = mock_server_accept_xx2(&mut rdr, &mut wr, radio_priv, true) else {
                return false;
            };
            if mock_server_recv_msg(&mut rdr, &mut sess).as_deref() != Some("bond_list") {
                return false;
            }
            let mut ct = [0u8; 640];
            let Ok(n) = sess.encrypt_message(long_reply.as_bytes(), &mut ct) else {
                return false;
            };
            let _ = writeln!(wr, "@KS MSG {}", encode_hex(ct.get(..n).unwrap_or(&[])));
            let _ = wr.flush();
            true
        });
        let Ok(mut c_wr) = c_sock.try_clone() else {
            return;
        };
        let mut c_rdr = BufReader::new(c_sock);
        let hs = connect_with_boot_retry(
            &mut c_rdr,
            &mut c_wr,
            client_priv,
            Some(radio_pub),
            false,
            None,
        );
        assert!(matches!(hs, Ok((_, true))), "bonded mock handshake failed");
        if let Ok((mut sess, true)) = hs {
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut sess,
                "bond-list",
                &[],
                Path::new("/tmp/unused_radios"),
                "/dev/mock_long_reply",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert_eq!(
                res.as_deref().ok(),
                Some(expected.as_str()),
                "CLI must decrypt a full 544 B companion reply, got: {res:?}"
            );
        }
        drop(c_rdr);
        drop(c_wr);
        assert_eq!(srv.join().ok(), Some(true));
    }

    /// Audit probe (2b-iii, kills mutant K15): if the final rename fails after the radio has
    /// committed, the encrypted staged backup is preserved on disk and never unlinked on drop.
    #[cfg(unix)]
    #[test]
    fn probe_pr2biii_failed_rename_preserves_staged_backup() {
        let dir = std::env::temp_dir().join(format!("kestrel_v2b_k15probe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        // An existing directory at the final path makes rename(file -> dir) fail.
        let final_p = dir.join("backup.ksrb");
        assert!(fs::create_dir_all(&final_p).is_ok());
        let staged = write_staged_ksrb_0600(&final_p, "ARMORED-PLACEHOLDER")
            .ok()
            .unwrap_or_else(|| unreachable!());
        let tmp = staged.tmp_path.clone();
        assert!(tmp.exists());
        assert!(
            staged.commit().is_err(),
            "rename onto a directory must fail"
        );
        assert!(
            tmp.exists(),
            "staged backup must be preserved when the final rename fails"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A6 + M11 (rev 3): CLI confirmation prompt titles, grouped 64-bit KEY, and `DDD DDD` SAS
    /// all come from the single `kestrel-core` table with zero drift against radio modals.
    #[test]
    fn ui_modal_a6_cli_titles_and_sas_key_parity_kills_m11() {
        use kestrel_core::companion::{
            confirm_title, format_key_4x4x4x4, format_key_bytes_4x4x4x4, format_sas_3x3,
            ConfirmModalKind,
        };

        // 1. Exact shared key & SAS formatting parity (including all-distinct digits `123 456`).
        let raw_fp = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let hex_fp = *b"0123456789abcdef";
        assert_eq!(format_key_bytes_4x4x4x4(&raw_fp), *b"0123-4567-89AB-CDEF");
        assert_eq!(format_key_4x4x4x4(&hex_fp), *b"0123-4567-89AB-CDEF");
        assert_eq!(format_sas_3x3(123_456), *b"123 456");
        assert_eq!(format_sas_3x3(2_594), *b"002 594");

        // 2. Verify EVERY CLI confirmation action prompt in `v2b.rs` references `confirm_title`
        //    (and matches the exact drawn title for all 11 kinds, killing M11).
        let expected: [(ConfirmModalKind, u16, &str); 11] = [
            (ConfirmModalKind::EnrollCommit, 0, "ENROLL COMMIT 3/3"),
            (ConfirmModalKind::EnrollWipe, 0, "CONFIRM FULL WIPE?"),
            (ConfirmModalKind::BondedWipe, 0, "CONFIRM FULL WIPE?"),
            (ConfirmModalKind::RecoverySet, 2, "SET RECOVERY #2"),
            (ConfirmModalKind::RecoveryClear, 0, "CLEAR RECOVERY?"),
            (ConfirmModalKind::RecoverUnpair, 0, "RECOVER UNPAIR?"),
            (ConfirmModalKind::BondAdd, 0, "ADD BONDED SLOT?"),
            (ConfirmModalKind::BondRevoke, 1, "REVOKE SLOT 1?"),
            (ConfirmModalKind::SessionAdd, 0, "ALLOW TEMP SESS?"),
            (ConfirmModalKind::CompanionLock, 0, "LOCK COMPANION?"),
            (
                ConfirmModalKind::EnrollLockStandalone,
                0,
                "LOCK STANDALONE?",
            ),
        ];
        for (kind, arg, exp) in expected {
            assert_eq!(confirm_title(kind, arg).as_str(), exp);
        }

        // Structural M11 backstop on production `v2b.rs`: every `await_physical_action*` call
        // site MUST pass `confirm_title(...)` (never a raw string literal that could drift from
        // the `kestrel-core` modal title table).
        let prod_src = include_str!("v2b.rs")
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or("");
        for stale in [
            "FULL RADIO WIPE",
            "ROTATE RECOVERY KEY",
            "ADD COMPANION SLOT",
            "REVOKE COMPANION SLOT",
            "ALLOW TEMPORARY SESSION",
            "SET RECOVERY ANCHOR",
            "LOCK COMPANION PORT",
            "CLEAR RECOVERY ANCHOR",
        ] {
            assert!(
                !prod_src.contains(stale),
                "M11: legacy hardcoded CLI confirm title `{stale}` found in production v2b.rs"
            );
        }
        // Check every `await_physical_action(` / `await_physical_action_classified(` call in
        // production code: its 2nd argument must NEVER be a string literal (`"..."`).
        for needle in [
            "await_physical_action(",
            "await_physical_action_classified(",
        ] {
            let mut rest = prod_src;
            while let Some(pos) = rest.find(needle) {
                let after = &rest[pos + needle.len()..];
                rest = after;
                if let Some(comma) = after.find(',') {
                    let arg2 = after[comma + 1..].trim_start();
                    assert!(
                        !arg2.starts_with('"'),
                        "M11: await_physical_action call passed a literal instead of confirm_title(): {arg2:.60}"
                    );
                }
            }
        }
        // And verify `ConfirmModalKind::` is wired at all 11 production confirm call sites
        // (with `confirm_title` called centrally inside `format_confirm_prompt` / `await_physical_action_classified`).
        assert!(
            prod_src.matches("ConfirmModalKind::").count() >= 11,
            "M11: expected all 11 CLI confirm prompt sites to pass typed ConfirmModalKind"
        );
        assert_eq!(
            parse_bond_list_slot_key_grouped(
                "ok slots=2/4 0:0123456789abcdef:primary(self) 1:fedcba9876543210:phone",
                1
            )
            .as_deref(),
            Some("FEDC-BA98-7654-3210")
        );
    }

    /// R-3 + W16 (A6 / M11): Execute EVERY CLI confirmation command path (`bond-add`,
    /// `session-add`, `bond-revoke`, `recovery-rotate`, `companion-lock`, `recovery-clear`,
    /// `wipe`, `enroll` with anchor & `--no-recovery`, `recover` unpair + rotate) against an
    /// in-memory mock radio and assert the exact `Radio must show: <TITLE> / <XXXX-XXXX-XXXX-XXXX>`
    /// banner emitted to the user. Kills W16 (wrong ConfirmModalKind on any command).
    #[test]
    #[allow(clippy::expect_used, clippy::indexing_slicing, clippy::too_many_lines)]
    fn ui_modal_r3_w16_cli_executes_every_confirm_command_with_title_and_key() {
        use std::os::unix::net::UnixStream;

        fn last_banner() -> String {
            LAST_CONFIRM_BANNER.with(|slot| slot.borrow().clone())
        }
        fn make_bonded_pair() -> (UnixStream, UnixStream, CompanionSession, CompanionSession) {
            let (c_sock, s_sock) = UnixStream::pair().expect("pair");
            let mut chs = CompanionHandshakeV2::new_initiator([0x31; 32], [0x32; 32], [0x33; 16])
                .expect("init");
            let mut nhs = CompanionHandshakeV2::new_responder([0x41; 32], [0x42; 32], [0x43; 16])
                .expect("resp");
            let mut m1 = [0u8; 32];
            let n1 = chs.write_msg1(&mut m1).expect("m1");
            nhs.read_msg1(&m1[..n1]).expect("r1");
            let mut m2 = [0u8; 128];
            let n2 = nhs.write_msg2(&mut m2).expect("m2");
            chs.read_msg2(&m2[..n2]).expect("r2");
            let mut m3 = [0u8; 80];
            let (n3, pend) = chs.write_msg3(&mut m3).expect("m3");
            let (mut s_sess, nonce_r) = nhs.read_msg3(&m3[..n3]).expect("r3");
            let mut c_sess = pend.verify_reveal(nonce_r).expect("rev");
            s_sess.set_authorized(true);
            c_sess.set_authorized(true);
            (c_sock, s_sock, c_sess, s_sess)
        }

        let dir = std::env::temp_dir().join(format!("kestrel_cli_r3_w16_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let radios_p = dir.join("known_radios.txt");

        // 1. bond-add -> Radio must show: ADD BONDED SLOT? / 1122-3344-5566-7788
        {
            let target_pk = [
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
                0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                0x0E, 0x0F, 0x10, 0x20,
            ];
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let cmd = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd");
                assert!(cmd.starts_with("bond_add "));
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS BOND_ADD_OK");
                let _ = wr.flush();
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let args = vec![encode_hex(&target_pk), "spare".to_string()];
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                "bond-add",
                &args,
                &radios_p,
                "/dev/mock_r3",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "bond-add failed: {res:?}");
            assert_eq!(
                last_banner(),
                "Radio must show: ADD BONDED SLOT? / 1122-3344-5566-7788"
            );
            assert!(srv.join().is_ok());
        }

        // 2. session-add -> Radio must show: ALLOW TEMP SESS? / AABB-CCDD-EEFF-0011
        {
            let temp_pk = [
                0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
                0x0D, 0x0E, 0x0F, 0x10,
            ];
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let cmd = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd");
                assert!(cmd.starts_with("session_add "));
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS SESSION_ADD_OK");
                let _ = wr.flush();
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let args = vec![encode_hex(&temp_pk)];
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                "session-add",
                &args,
                &radios_p,
                "/dev/mock_r3",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "session-add failed: {res:?}");
            assert_eq!(
                last_banner(),
                "Radio must show: ALLOW TEMP SESS? / AABB-CCDD-EEFF-0011"
            );
            assert!(srv.join().is_ok());
        }

        // 3. bond-revoke 1 -> queries bond_list -> Radio must show: REVOKE SLOT 1? / FEDC-BA98-7654-3210
        {
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let cmd1 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd1");
                assert_eq!(cmd1, "bond_list");
                mock_server_send_msg(
                    &mut wr,
                    &mut s_sess,
                    "ok slots=2/4 0:0123456789abcdef:primary(self) 1:fedcba9876543210:phone",
                );
                let cmd2 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd2");
                assert_eq!(cmd2, "bond_revoke 1");
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS REVOKE_OK slot=1");
                let _ = wr.flush();
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let args = vec!["1".to_string()];
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                "bond-revoke",
                &args,
                &radios_p,
                "/dev/mock_r3",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "bond-revoke failed: {res:?}");
            assert_eq!(
                last_banner(),
                "Radio must show: REVOKE SLOT 1? / FEDC-BA98-7654-3210"
            );
            assert!(srv.join().is_ok());
        }

        // 4. recovery-rotate (epoch 1 -> #2) -> Radio must show: SET RECOVERY #2 / <r_pub grouped>
        {
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let c1 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("c1");
                assert_eq!(c1, "enroll_status");
                let st = format!(
                    "ok enrolled_before=1 fresh=0 factory_anchor=0 anchor_epoch=1 local_confirm=1 companion_locked=0 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=US915 txpwr=10 trust_digest={}",
                    encode_hex(&[0x11u8; 8]),
                    encode_hex(&[0x22u8; 8]),
                    encode_hex(&[0x33u8; 32]),
                );
                mock_server_send_msg(&mut wr, &mut s_sess, &st);
                let c2 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("c2");
                let rpub_hex = c2
                    .split_ascii_whitespace()
                    .nth(2)
                    .expect("r_pub")
                    .to_string();
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS RECOVERY_OK epoch=2");
                let _ = wr.flush();
                rpub_hex
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                "recovery-rotate",
                &[],
                &radios_p,
                "/dev/mock_r3",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "recovery-rotate failed: {res:?}");
            let rpub_hex = srv.join().expect("srv");
            let rpub_bytes = decode_hex(&rpub_hex).expect("hex");
            assert_eq!(
                last_banner(),
                format!(
                    "Radio must show: SET RECOVERY #2 / {}",
                    format_key_fp_grouped(&rpub_bytes)
                )
            );
        }

        // 5. companion-lock, recovery-clear, wipe -> exact titles with zero drift
        for (subcmd, wire_cmd, ok_evt, expected_banner) in [
            (
                "companion-lock",
                "companion_lock",
                "@KS COMPANION_LOCKED",
                "Radio must show: LOCK COMPANION?",
            ),
            (
                "recovery-clear",
                "recovery_clear",
                "@KS RECOVERY_CLEARED",
                "Radio must show: CLEAR RECOVERY?",
            ),
            (
                "wipe",
                "wipe",
                "@KS WIPE_OK",
                "Radio must show: CONFIRM FULL WIPE?",
            ),
        ] {
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let exp_wire = wire_cmd.to_string();
            let evt = ok_evt.to_string();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let c = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd");
                assert_eq!(c, exp_wire);
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "{evt}");
                let _ = wr.flush();
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                subcmd,
                &[],
                &radios_p,
                "/dev/mock_r3",
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "{subcmd} failed: {res:?}");
            assert_eq!(last_banner(), expected_banner);
            assert!(srv.join().is_ok());
        }

        // 6. enroll_commit (with anchor AND --no-recovery) -> exact title + anchor key / NO ANCHOR
        for no_rec in [false, true] {
            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            c_sess.set_authorized(false);
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let _ = writeln!(wr, "@KS AUTH_OK");
                let _ = wr.flush();
                let mut pin_line = String::new();
                let _ = rdr.read_line(&mut pin_line);
                assert_eq!(pin_line.trim(), "@KS PINNED enroll");
                let _ = writeln!(wr, "@KS PIN_OK enrolling=1");
                let _ = wr.flush();
                let c1 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("c1");
                assert_eq!(c1, "enroll_status");
                let st = format!(
                    "ok enrolled_before=0 fresh=1 factory_anchor=0 anchor_epoch=0 local_confirm=1 companion_locked=0 node_id={} key_fp={} role=client pins=0 gw_peers=0 rules=0 admins=0 ble_allow=0 ble_uplink=0 groups=0 bridge=0 ble_bridge=0 region=UNSET txpwr=10 trust_digest={}",
                    encode_hex(&[0x55u8; 8]),
                    encode_hex(&[0x66u8; 8]),
                    encode_hex(&[0x77u8; 32]),
                );
                mock_server_send_msg(&mut wr, &mut s_sess, &st);
                let c2 = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("c2");
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(
                    wr,
                    "@KS ENROLL_OK bonded=true anchor={} epoch={}",
                    u8::from(!no_rec),
                    u8::from(!no_rec)
                );
                let _ = wr.flush();
                c2
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let res = run_enroll_flow(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                &radios_p,
                "/dev/mock_r3_enroll",
                no_rec,
                false,
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(res.is_ok(), "enroll(no_rec={no_rec}) failed: {res:?}");
            let c2 = srv.join().expect("srv");
            if no_rec {
                assert_eq!(
                    last_banner(),
                    "Radio must show: ENROLL COMMIT 3/3 / NO ANCHOR"
                );
            } else {
                let rpub_hex = c2.split_ascii_whitespace().nth(2).expect("r_pub");
                let rpub_bytes = decode_hex(rpub_hex).expect("hex");
                assert_eq!(
                    last_banner(),
                    format!(
                        "Radio must show: ENROLL COMMIT 3/3 / {}",
                        format_key_fp_grouped(&rpub_bytes)
                    )
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// R-2 + S-3 (`Y23`): `ERR wipe_failed` and `ERR wipe_not_durable` map to plain-English
    /// `WIPE INCOMPLETE` recovery guidance (never "device rejected CONFIRM FULL WIPE?"), drop
    /// the stale local pin, preserve pins on genuine user rejection, and pin the >= 110 s
    /// wipe confirm wait budget (`90 s` window + `10 s` async flush + margin).
    #[test]
    #[allow(clippy::expect_used, clippy::indexing_slicing, clippy::too_many_lines)]
    fn r2_s3_wipe_failure_guidance_drops_pin_and_wait_budget() {
        use crate::lookup_pinned_radio;
        use std::os::unix::net::UnixStream;

        // S-3 / Y23: device window (90 s) + async flush deadline (10 s) + margin (>= 110 s).
        const {
            assert!(
                CONFIRM_WAIT_SECS >= 110,
                "S-3/Y23: CONFIRM_WAIT_SECS must cover 90 s window + 10 s flush + margin"
            );
        }

        let dir = std::env::temp_dir().join(format!(
            "kestrel_r2_wipe_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let radios_p = dir.join("radios.json");

        let make_bonded_pair = || {
            let (c_sock, s_sock) = UnixStream::pair().expect("pair");
            let mut chs = CompanionHandshakeV2::new_initiator([0x31; 32], [0x32; 32], [0x33; 16])
                .expect("init");
            let mut nhs = CompanionHandshakeV2::new_responder([0x41; 32], [0x42; 32], [0x43; 16])
                .expect("resp");
            let mut m1 = [0u8; 32];
            let n1 = chs.write_msg1(&mut m1).expect("m1");
            nhs.read_msg1(&m1[..n1]).expect("r1");
            let mut m2 = [0u8; 128];
            let n2 = nhs.write_msg2(&mut m2).expect("m2");
            chs.read_msg2(&m2[..n2]).expect("r2");
            let mut m3 = [0u8; 80];
            let (n3, pend) = chs.write_msg3(&mut m3).expect("m3");
            let (mut s_sess, nonce_r) = nhs.read_msg3(&m3[..n3]).expect("r3");
            let mut c_sess = pend.verify_reveal(nonce_r).expect("rev");
            s_sess.set_authorized(true);
            c_sess.set_authorized(true);
            (c_sock, s_sock, c_sess, s_sess)
        };

        // 1. Both `ERR wipe_failed` and `ERR wipe_not_durable` on `wipe` (BondedWipe):
        for (port_tag, err_code) in [
            ("/dev/mock_r2_wipe_failed", "ERR wipe_failed"),
            ("/dev/mock_r2_wipe_not_durable", "ERR wipe_not_durable"),
        ] {
            save_pinned_radio(&radios_p, port_tag, &[0xAAu8; 32]).expect("save pin");
            assert!(
                lookup_pinned_radio(&radios_p, port_tag)
                    .expect("lookup")
                    .is_some(),
                "pin should exist before wipe"
            );

            let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
            let code_owned = err_code.to_string();
            let srv = std::thread::spawn(move || {
                let mut wr = s_sock.try_clone().expect("clone");
                let mut rdr = BufReader::new(s_sock);
                let c = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd");
                assert_eq!(c, "wipe");
                mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
                let _ = writeln!(wr, "@KS {code_owned}");
                let _ = wr.flush();
            });
            let mut c_wr = c_sock.try_clone().expect("clone");
            let mut c_rdr = BufReader::new(c_sock);
            let res = run_bonded_v2b_subcommand(
                &mut c_rdr,
                &mut c_wr,
                &mut c_sess,
                "wipe",
                &[],
                &radios_p,
                port_tag,
                None,
                KsrbKdfParams::FLOOR,
                true,
            );
            assert!(srv.join().is_ok());
            let err_msg = res.expect_err("incomplete wipe must return Err");
            assert!(
                !err_msg.contains("device rejected"),
                "R-2: must not misreport incomplete wipe as user rejection: {err_msg}"
            );
            assert!(err_msg.contains(err_code), "missing error code: {err_msg}");
            assert!(
                err_msg.contains("did not finish") && err_msg.contains("WIPE INCOMPLETE"),
                "missing plain-English state: {err_msg}"
            );
            assert!(
                err_msg.contains("5 s") && err_msg.contains("erases nothing beyond"),
                "missing action/cost guidance: {err_msg}"
            );
            assert!(
                err_msg.contains("loses power")
                    && err_msg.contains("old keys")
                    && err_msg.contains("wipe"),
                "missing power-loss caveat: {err_msg}"
            );
            assert!(
                lookup_pinned_radio(&radios_p, port_tag)
                    .expect("lookup")
                    .is_none(),
                "R-2: stale pin must be dropped on {err_code}"
            );
        }

        // 2. EnrollWipe path through `await_physical_action_classified` + `map_wipe_action_error`:
        for err_code in ["ERR wipe_failed", "ERR wipe_not_durable"] {
            let port_tag = "/dev/mock_r2_enroll_wipe";
            save_pinned_radio(&radios_p, port_tag, &[0xBBu8; 32]).expect("save pin");
            let wire = format!("@KS {err_code}\n");
            let mut rdr = BufReader::new(wire.as_bytes());
            let err_msg = await_physical_action_classified(
                &mut rdr,
                kestrel_core::companion::ConfirmModalKind::EnrollWipe,
                0,
                None,
                "WIPE_OK",
            )
            .map_err(|e| map_wipe_action_error(e, &radios_p, port_tag))
            .expect_err("enroll_wipe failure must return Err");
            assert!(!err_msg.contains("device rejected"), "{err_msg}");
            assert!(err_msg.contains(err_code) && err_msg.contains("WIPE INCOMPLETE"));
            assert!(lookup_pinned_radio(&radios_p, port_tag)
                .expect("lookup")
                .is_none());
        }

        // 3. Genuine user rejection (`ERR confirm_rejected`) keeps the rejection wording and pin:
        let rej_port = "/dev/mock_r2_rejected";
        save_pinned_radio(&radios_p, rej_port, &[0xCCu8; 32]).expect("save pin");
        let (c_sock, s_sock, mut c_sess, mut s_sess) = make_bonded_pair();
        let srv = std::thread::spawn(move || {
            let mut wr = s_sock.try_clone().expect("clone");
            let mut rdr = BufReader::new(s_sock);
            let c = mock_server_recv_msg(&mut rdr, &mut s_sess).expect("cmd");
            assert_eq!(c, "wipe");
            mock_server_send_msg(&mut wr, &mut s_sess, "ok confirm_on_device");
            let _ = writeln!(wr, "@KS ERR confirm_rejected");
            let _ = wr.flush();
        });
        let mut c_wr = c_sock.try_clone().expect("clone");
        let mut c_rdr = BufReader::new(c_sock);
        let rej_err = run_bonded_v2b_subcommand(
            &mut c_rdr,
            &mut c_wr,
            &mut c_sess,
            "wipe",
            &[],
            &radios_p,
            rej_port,
            None,
            KsrbKdfParams::FLOOR,
            true,
        )
        .expect_err("user rejection must return Err");
        assert!(srv.join().is_ok());
        assert!(
            rej_err.contains("device rejected CONFIRM FULL WIPE?: ERR confirm_rejected"),
            "unexpected rejection msg: {rej_err}"
        );
        assert!(
            lookup_pinned_radio(&radios_p, rej_port)
                .expect("lookup")
                .is_some(),
            "user rejection must preserve the local pin"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
