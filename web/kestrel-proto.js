// SPDX-License-Identifier: Apache-2.0 OR MIT
// Kestrel Console — Wire, KS-BLE-1 Piconet, CBOR, and Serial Telemetry Codecs
// Zero external dependencies; works identically in browsers (ES modules) and Node.js tests.

export const BLE_MAX_FRAME_LEN = 512;
// RFC-0006 §3.4 / crates/kestrel-core/src/piconet.rs KSLF authenticated BLE link envelope constants:
// 22 B header + 16 B HMAC-BLAKE2s tag = 38 B overhead; LoRa wire frame is 26..=255 B -> 64..=293 B
// exact envelope size inside a 320 B buffer (`BLE_AUTH_MAX_FRAME_LEN`).
export const BLE_AUTH_FRAME_VER = 1;
export const BLE_AUTH_ENV_HDR_LEN = 22;
export const BLE_AUTH_ENV_MAC_LEN = 16;
export const BLE_AUTH_ENV_OVERHEAD = BLE_AUTH_ENV_HDR_LEN + BLE_AUTH_ENV_MAC_LEN;
export const BLE_AUTH_MIN_FRAME_LEN = 26 + BLE_AUTH_ENV_OVERHEAD; // 64 B
export const BLE_AUTH_EXACT_MAX_FRAME_LEN = 255 + BLE_AUTH_ENV_OVERHEAD; // 293 B
export const BLE_AUTH_MAX_FRAME_LEN = 320;
export const BLE_AUTH_FLAGS_MASK = 0x03;
export const BLE_CHANNEL_AUTH_WIRE = 3;

export const KS_BLE_UUIDS = {
  service: "61006c13-f5e0-4462-a5b0-4142258f333c",
  tx: "206804d9-4dff-4267-b23b-33dba003c9a5",
  rx: "196fb5e0-4054-4460-8d73-85570c63feed",
  info: "0e5873c9-e074-4da4-95f1-919645649b10",
};

export const ROLE_FLAGS = {
  HANDHELD: 1 << 0,
  ROUTER: 1 << 1,
  GATEWAY: 1 << 2,
  BRIDGE_ENABLED: 1 << 3,
  LESC_REQUIRED: 1 << 4,
};

export const NET_FAMILIES = {
  0: { id: 0, key: "kestrel", name: "Kestrel Native", short: "KS", css: "net-ks" },
  1: { id: 1, key: "meshtastic", name: "Meshtastic", short: "MT", css: "net-mt" },
  2: { id: 2, key: "meshcore", name: "MeshCore", short: "MC", css: "net-mc" },
  3: { id: 3, key: "reticulum", name: "Reticulum", short: "RNS", css: "net-rns" },
  4: { id: 4, key: "packet", name: "Packet / AX.25", short: "PKT", css: "net-ext" },
};

export const TRUST_TIERS = {
  0: { id: 0, code: "T0", marker: "★", label: "Kestrel Verified", desc: "End-to-end Ed25519 / Noise_IK authenticated", css: "tier-0" },
  1: { id: 1, code: "T1", marker: "+", label: "External Signed", desc: "Gateway-verified per-sender asymmetric signature", css: "tier-1" },
  2: { id: 2, code: "T2", marker: "~", label: "Shared Secret (PSK)", desc: "External shared channel key (spoofable by key holders)", css: "tier-2" },
  3: { id: 3, code: "T3", marker: "!", label: "Unauthenticated", desc: "External cleartext or unverified sender", css: "tier-3" },
};

export const FRAME_TYPES = {
  0: "GROUP_DATA",
  1: "DM_HANDSHAKE",
  2: "DM_DATA",
  3: "BEACON_IDENTITY",
  4: "ACK_RECEIPT",
  5: "LINK_CONTROL",
  6: "OPEN",
};

export const OPEN_KINDS = {
  0x01: "TEXT",
  0x02: "URGENT",
  0x03: "INTERROGATE",
  0x81: "DISTRESS",
  0x82: "DISTRESS_KEY",
  0x83: "DISTRESS_CANCEL",
  0x84: "DISTRESS_TEST",
};

/**
 * Only genuine `OPEN_KIND_DISTRESS` (0x81) may trigger a loud SOS alarm.
 * Standalone `DISTRESS_KEY` (0x82), `DISTRESS_CANCEL` (0x83), and `DISTRESS_TEST` (0x84)
 * drills MUST NEVER raise an audible alarm (`Draft 5 §11`).
 */
export function triggersDistressAlarm(kind) {
  return Number(kind) === 0x81;
}

/**
 * Strip Unicode bidirectional override/isolate/mark characters and C0/DEL/C1 controls from
 * untrusted Open/SOS display text (`Draft 5 §11`).
 */
export function stripBidiControls(raw) {
  let out = "";
  for (const ch of String(raw ?? "")) {
    const cp = ch.codePointAt(0);
    if (
      cp === 0x061c ||
      cp === 0x200e ||
      cp === 0x200f ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069)
    ) {
      continue;
    }
    if (cp === 0x0a || cp === 0x0d || cp === 0x09) {
      out += " ";
    } else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
      continue;
    } else {
      out += ch;
    }
  }
  return out;
}

export function familyMeta(famId, tag = "") {
  if (NET_FAMILIES[famId]) return NET_FAMILIES[famId];
  const upper = String(tag || "").toUpperCase();
  if (upper.includes("MT") || upper.includes("PSK")) return NET_FAMILIES[1];
  if (upper.includes("MC") || upper.includes("RPT")) return NET_FAMILIES[2];
  if (upper.includes("RNS") || upper.includes("RET")) return NET_FAMILIES[3];
  return { id: famId ?? 99, key: "ext", name: tag || "External Mesh", short: "EXT", css: "net-ext" };
}

export function trustMeta(tier) {
  return TRUST_TIERS[tier] || TRUST_TIERS[3];
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = String(hex).trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0) throw new Error("odd hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error("invalid hex");
    out[i] = v;
  }
  return out;
}

/**
 * Decode RFC-0006 §3.2 40-byte KS_PICONET_INFO GATT characteristic value.
 */
export function decodePiconetInfo(dataViewOrBytes) {
  const bytes = dataViewOrBytes instanceof DataView
    ? new Uint8Array(dataViewOrBytes.buffer, dataViewOrBytes.byteOffset, dataViewOrBytes.byteLength)
    : new Uint8Array(dataViewOrBytes);
  if (bytes.length !== 40) {
    throw new Error(`invalid KS_PICONET_INFO length: ${bytes.length}`);
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const protoVer = dv.getUint8(0);
  if (protoVer !== 1) throw new Error(`unsupported KS-BLE-1 proto_ver: ${protoVer}`);
  const nodeId = bytesToHex(bytes.subarray(1, 9));
  const roleFlags = dv.getUint16(9, true);
  const gwFamilyMask = dv.getUint32(11, true);
  const maxFrameLen = dv.getUint16(15, true);
  const roles = [];
  if (roleFlags & ROLE_FLAGS.HANDHELD) roles.push("Handheld");
  if (roleFlags & ROLE_FLAGS.ROUTER) roles.push("Router");
  if (roleFlags & ROLE_FLAGS.GATEWAY) roles.push("Gateway");
  if (roleFlags & ROLE_FLAGS.BRIDGE_ENABLED) roles.push("BridgeOn");
  if (roleFlags & ROLE_FLAGS.LESC_REQUIRED) roles.push("LESC");
  return { protoVer, nodeId, roleFlags, roles, gwFamilyMask, maxFrameLen };
}

/**
 * RFC-0006 §3.3 KS-BLE-1 outbound chunk framer.
 * Splits a Kestrel wire frame into 4-byte-headed ATT chunks (maxAttPayload >= 20).
 */
export function chunkBleFrame(frameBytes, msgSeq = 0, channel = 0, maxAttPayload = 244) {
  const bytes = new Uint8Array(frameBytes);
  if (maxAttPayload < 20) throw new Error("ATT payload < 20");
  if (bytes.length === 0 || bytes.length > BLE_MAX_FRAME_LEN) throw new Error("invalid BLE frame len");
  const chunkCap = maxAttPayload - 4;
  const chunks = [];
  let offset = 0;
  while (offset < bytes.length) {
    const slice = bytes.subarray(offset, Math.min(offset + chunkCap, bytes.length));
    const isStart = offset === 0;
    const isEnd = offset + slice.length >= bytes.length;
    const flags = (isStart ? 0x01 : 0) | (isEnd ? 0x02 : 0) | ((channel & 0x03) << 2);
    const out = new Uint8Array(4 + slice.length);
    out[0] = flags;
    out[1] = msgSeq & 0xff;
    const meta = isStart ? bytes.length : offset;
    out[2] = meta & 0xff;
    out[3] = (meta >> 8) & 0xff;
    out.set(slice, 4);
    chunks.push(out);
    offset += slice.length;
  }
  return chunks;
}

/**
 * RFC-0006 §3.3 KS-BLE-1 inbound chunk reassembler.
 */
export class BleChunkReassembler {
  constructor() {
    this.reset();
  }

  reset() {
    this.active = false;
    this.msgSeq = 0;
    this.channel = 0;
    this.expectedLen = 0;
    this.written = 0;
    this.buf = new Uint8Array(BLE_MAX_FRAME_LEN);
    this.startedAt = 0;
  }

  push(chunkBytes, nowMs = Date.now()) {
    const chunk = chunkBytes instanceof DataView
      ? new Uint8Array(chunkBytes.buffer, chunkBytes.byteOffset, chunkBytes.byteLength)
      : new Uint8Array(chunkBytes);
    if (chunk.length < 5) throw new Error("chunk too short");
    const flags = chunk[0];
    if ((flags & 0xf0) !== 0) throw new Error("reserved flags set");
    const isStart = (flags & 0x01) !== 0;
    const isEnd = (flags & 0x02) !== 0;
    const channel = (flags >> 2) & 0x03;
    const msgSeq = chunk[1];
    const field = chunk[2] | (chunk[3] << 8);
    const payload = chunk.subarray(4);

    if (isStart) {
      if (field === 0 || field > BLE_MAX_FRAME_LEN || payload.length > field) {
        this.reset();
        throw new Error("invalid start chunk len");
      }
      this.active = true;
      this.msgSeq = msgSeq;
      this.channel = channel;
      this.expectedLen = field;
      this.written = payload.length;
      this.startedAt = nowMs;
      this.buf.set(payload, 0);
      if (isEnd) {
        if (this.written !== this.expectedLen) {
          this.reset();
          throw new Error("single-chunk len mismatch");
        }
        const frame = this.buf.slice(0, this.expectedLen);
        this.reset();
        return { channel, frame };
      }
      return null;
    }

    if (!this.active) throw new Error("unexpected continuation chunk");
    if (nowMs - this.startedAt > 2000) {
      this.reset();
      throw new Error("reassembly timeout");
    }
    if (msgSeq !== this.msgSeq || channel !== this.channel || field !== this.written) {
      this.reset();
      throw new Error("chunk sequence/offset mismatch");
    }
    if (this.written + payload.length > this.expectedLen) {
      this.reset();
      throw new Error("chunk overflow");
    }
    this.buf.set(payload, this.written);
    this.written += payload.length;
    if (isEnd) {
      if (this.written !== this.expectedLen) {
        this.reset();
        throw new Error("final length mismatch");
      }
      const frame = this.buf.slice(0, this.expectedLen);
      this.reset();
      return { channel, frame };
    }
    return null;
  }
}

/**
 * Decode a KS-BLE-1 KSLF authenticated link-layer envelope (RFC-0006 §3.4 / piconet.rs):
 * `"KSLF"` magic, version 1, flags mask 0x03, seq != 0, total length 64..=293 B,
 * plus optional inner RFC-0002 wire header starting at byte offset 22 (unverified by console).
 */
export function decodeKslfSummary(raw) {
  const bytes = new Uint8Array(raw);
  if (
    bytes.length >= BLE_AUTH_MIN_FRAME_LEN &&
    bytes.length <= BLE_AUTH_EXACT_MAX_FRAME_LEN &&
    bytes[0] === 0x4b &&
    bytes[1] === 0x53 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = dv.getUint8(4);
    const flags = dv.getUint8(5);
    const seq = dv.getUint32(6, true);
    if (version !== BLE_AUTH_FRAME_VER) return null;
    if ((flags & ~BLE_AUTH_FLAGS_MASK) !== 0) return null;
    if (seq === 0) return null;
    const innerSlice = bytes.subarray(BLE_AUTH_ENV_HDR_LEN, bytes.length - BLE_AUTH_ENV_MAC_LEN);
    const innerHeader = decodeKestrelHeader(innerSlice, 255);
    return {
      magic: "KSLF",
      version,
      flags,
      seq,
      totalLen: bytes.length,
      innerHeader,
    };
  }
  return null;
}

/**
 * Decode RFC-0002 §2.3 26-byte Kestrel v1 wire FrameHeader with full pre-crypto checks (rules 1-9).
 */
export function decodeKestrelHeader(raw, maxMtu = BLE_MAX_FRAME_LEN) {
  const bytes = new Uint8Array(raw);
  if (bytes.length < 26 || bytes.length > maxMtu) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const b0 = dv.getUint8(0);
  const b1 = dv.getUint8(1);
  if ((b0 & 0xf0) !== 0 || (b1 & 0xfc) !== 0) return null;
  const hopLimit = b0 & 0x0f;
  const transitFlags = b1;
  const nextHop = dv.getUint16(2, true);
  const relayId = dv.getUint16(4, true);
  const verType = dv.getUint8(6);
  const version = (verType >> 4) & 0x0f;
  if (version !== 1) return null;
  const frameType = verType & 0x0f;
  if (frameType > 6) return null;
  const imm = dv.getUint8(7);
  const hopStart = imm & 0x07;
  if (hopLimit > hopStart) return null;
  const wantAck = (imm & 0x08) !== 0;
  const okToBridge = (imm & 0x10) !== 0;
  const isBroadcast = (imm & 0x20) !== 0;
  const qosClass = (imm >> 6) & 0x03;
  // Rule 7: LINK_CONTROL must be 0-hop.
  if (frameType === 5 && (hopStart !== 0 || hopLimit !== 0)) return null;
  // Rule 8: is_broadcast must match frame type requirement in RFC-0002 §2.3.
  if ((frameType === 0 || frameType === 3 || frameType === 6) && !isBroadcast) return null;
  if ((frameType === 1 || frameType === 2 || frameType === 4) && isBroadcast) return null;
  // Rule 9: ACK_RECEIPT and OPEN must never set want_ack; OPEN must never set ok_to_bridge.
  if (frameType === 4 && wantAck) return null;
  if (frameType === 6 && (wantAck || okToBridge)) return null;
  const srcBytes = bytes.subarray(8, 16);
  // Rule 5: src_id must not be all-0x00 or all-0xFF.
  let allZero = true;
  let allFf = true;
  for (let i = 0; i < 8; i++) {
    if (srcBytes[i] !== 0x00) allZero = false;
    if (srcBytes[i] !== 0xff) allFf = false;
  }
  if (allZero || allFf) return null;
  const srcId = bytesToHex(srcBytes);
  const dstTag = bytesToHex(bytes.subarray(16, 20));
  // RFC-0002 §2.3 / Open (0x6): OPEN frames must carry `OPEN_TAG` (`BLAKE2s("kestrel-v1-open-tag")[..4]` = 75637842).
  if (frameType === 6 && dstTag !== "75637842") return null;
  const epoch = dv.getUint16(20, true);
  const seq = dv.getUint32(22, true);
  if (epoch === 0 || seq === 0) return null;
  return {
    version,
    hopLimit,
    transitFlags,
    nextHop,
    relayId,
    frameType,
    frameTypeName: FRAME_TYPES[frameType] || `TYPE_${frameType}`,
    hopStart,
    hopsTaken: Math.max(0, hopStart - hopLimit),
    wantAck,
    okToBridge,
    isBroadcast,
    qosClass,
    srcId,
    dstTag,
    epoch,
    seq,
  };
}

/**
 * Parse a single serial console line from a Kestrel node (`[KESTREL_JSON]` or `[KESTREL ...]`).
 */
export function parseSerialLine(rawLine) {
  const line = String(rawLine || "").trim();
  if (!line) return null;

  if (line.startsWith("[KESTREL_JSON]")) {
    const jsonPart = line.slice("[KESTREL_JSON]".length).trim();
    try {
      const obj = JSON.parse(jsonPart);
      return { source: "json", data: obj };
    } catch {
      return { source: "raw", line };
    }
  }

  // Backwards-compatible parser for human-readable `[KESTREL ...]` lines
  const m = /^\[KESTREL\s+([A-Z0-9_]+)\]\s*(.*)$/.exec(line);
  if (!m) return { source: "raw", line };
  const tag = m[1];
  const rest = m[2] || "";
  const kv = {};
  const textIdx = rest.indexOf(" text=");
  const kvPart = textIdx >= 0 ? rest.slice(0, textIdx) : rest;
  if (textIdx >= 0) kv.text = rest.slice(textIdx + 6);
  for (const tok of kvPart.split(/\s+/)) {
    const eq = tok.indexOf("=");
    if (eq > 0) kv[tok.slice(0, eq)] = tok.slice(eq + 1);
  }
  return { source: "log", tag, kv, line };
}

/**
 * Parse a verified `[KESTREL OPEN_RX]` log line into a sanitized Open/SOS inbox record.
 */
export function parseOpenRxLog(parsed) {
  if (!parsed || parsed.source !== "log" || parsed.tag !== "OPEN_RX") return null;
  const kv = parsed.kv || {};
  const kind = Number.parseInt(String(kv.kind || ""), 16);
  if (!Number.isFinite(kind) || !OPEN_KINDS[kind]) return null;
  const srcId = String(kv.src || "").toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(srcId)) return null;
  const powBits = Number.parseInt(String(kv.pow || "0"), 10);
  const rssi = Number.parseInt(String(kv.rssi || "0"), 10);
  return {
    kind,
    kindName: OPEN_KINDS[kind],
    srcId,
    powBits: Number.isFinite(powBits) ? powBits : 0,
    alarm: triggersDistressAlarm(kind),
    isDrill: kind === 0x84,
    relay: kv.relay === "true",
    rssi: Number.isFinite(rssi) ? rssi : 0,
    text: stripBidiControls(kv.text || ""),
  };
}

export function formatUtcOffset(offsetMin) {
  const neg = offsetMin < 0;
  const abs = Math.abs(Math.trunc(offsetMin || 0));
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `${neg ? "-" : "+"}${hh}:${mm}`;
}

export function sanitizeUtcOffset(v) {
  const s = String(v || "").trim();
  const m = /^([+-])(\d{2}):(\d{2})$/.exec(s);
  if (!m) return "+00:00";
  const sign = m[1] === "-" ? -1 : 1;
  const hh = Number(m[2]);
  const mm = Number(m[3]);
  if (mm >= 60) return "+00:00";
  const totalMin = sign * (hh * 60 + mm);
  if (totalMin < -720 || totalMin > 840) return "+00:00";
  return s;
}

export const GNSS_SPOOF_STATES = new Set(["unk", "ok", "warn", "alert"]);
export const GNSS_JAM_STATES = new Set(["unk", "ok", "warn", "crit"]);

const DEFAULT_GNSS_STATE = Object.freeze({
  ubx: false,
  fix: 0,
  fix_ok: false,
  sv: 0,
  hacc_mm: 0,
  spoof: "unk",
  jam: "unk",
  jam_ind: 0,
  rx_err: 0,
  rx_ovf: 0,
  baud: 0,
  rx_ring_ovf: 0,
  alt_m: 0,
  spd_cms: 0,
  hdg_d10: -1,
});

export function sanitizeGnssState(raw, fallback = null) {
  const base =
    fallback && typeof fallback === "object"
      ? { ...DEFAULT_GNSS_STATE, ...fallback }
      : DEFAULT_GNSS_STATE;
  if (!raw || typeof raw !== "object") return { ...base };
  const clampInt = (v, min, max, dflt) => {
    const n = Number(v);
    if (!Number.isFinite(n)) return dflt;
    return Math.min(max, Math.max(min, Math.trunc(n)));
  };
  const parseBool = (v, dflt) =>
    v !== undefined ? (v === true || v === 1 || v === "1" || v === "true") : dflt;
  const spoofRaw = typeof raw.spoof === "string" ? raw.spoof.trim().toLowerCase() : base.spoof;
  const jamRaw = typeof raw.jam === "string" ? raw.jam.trim().toLowerCase() : base.jam;
  const fix = clampInt(raw.fix, 0, 5, base.fix);
  const hdgRaw = raw.hdg_d10 !== undefined ? Number(raw.hdg_d10) : base.hdg_d10;
  const hdg_d10 =
    Number.isFinite(hdgRaw) && hdgRaw >= 0 && hdgRaw < 3600 ? Math.trunc(hdgRaw) : -1;
  return {
    ubx: parseBool(raw.ubx, base.ubx),
    fix,
    fix_ok: parseBool(raw.fix_ok, base.fix_ok),
    sv: clampInt(raw.sv, 0, 255, base.sv),
    hacc_mm: clampInt(raw.hacc_mm, 0, 1_000_000_000, base.hacc_mm),
    spoof: GNSS_SPOOF_STATES.has(spoofRaw) ? spoofRaw : "unk",
    jam: GNSS_JAM_STATES.has(jamRaw) ? jamRaw : "unk",
    jam_ind: clampInt(raw.jam_ind, 0, 255, base.jam_ind),
    rx_err: clampInt(raw.rx_err, 0, 65535, base.rx_err),
    rx_ovf: clampInt(raw.rx_ovf, 0, 65535, base.rx_ovf),
    baud: clampInt(raw.baud, 0, 921_600, base.baud),
    rx_ring_ovf: clampInt(raw.rx_ring_ovf, 0, 65535, base.rx_ring_ovf),
    alt_m: clampInt(raw.alt_m, -1000, 30_000, base.alt_m),
    spd_cms: clampInt(raw.spd_cms, 0, 65535, base.spd_cms),
    hdg_d10,
  };
}

/**
 * Parse a PR #38 GNSS telemetry reply from either the bonded companion (`ok gnss ...`)
 * or debug serial console (`[KESTREL GNSS] ...`).
 */
export function parseGnssReply(rawLine) {
  const line = String(rawLine || "").trim();
  let rest = null;
  if (line.startsWith("ok gnss ")) {
    rest = line.slice("ok gnss ".length);
  } else if (line.startsWith("[KESTREL GNSS] ")) {
    rest = line.slice("[KESTREL GNSS] ".length);
  } else {
    return null;
  }
  const kv = Object.create(null);
  for (const tok of rest.split(/\s+/)) {
    const eq = tok.indexOf("=");
    if (eq > 0) kv[tok.slice(0, eq)] = tok.slice(eq + 1);
  }
  if (kv.fix === undefined && kv.ubx === undefined) return null;
  const gnss = sanitizeGnssState(kv);
  const hasCoords = kv.has_coords === "1" || kv.has_coords === "true";
  const latE5 = Number(kv.lat_e5);
  const lonE5 = Number(kv.lon_e5);
  const tzMin = Number(kv.tz_min);
  const coordsValid =
    hasCoords &&
    Number.isFinite(latE5) &&
    Number.isFinite(lonE5) &&
    latE5 >= -9_000_000 &&
    latE5 <= 9_000_000 &&
    lonE5 >= -18_000_000 &&
    lonE5 <= 18_000_000;
  return {
    gnss,
    has_coords: coordsValid,
    lat_e5: coordsValid ? Math.trunc(latE5) : 0,
    lon_e5: coordsValid ? Math.trunc(lonE5) : 0,
    tz_min: Number.isFinite(tzMin) && tzMin >= -720 && tzMin <= 840 ? Math.trunc(tzMin) : null,
  };
}

const EARTH_RADIUS_M = 6_371_000;
const DEG_TO_RAD = Math.PI / 180;

/**
 * Great-circle Haversine distance in meters between two WGS-84 coordinates.
 */
export function haversineMeters(lat1Deg, lon1Deg, lat2Deg, lon2Deg) {
  if (
    !Number.isFinite(lat1Deg) ||
    !Number.isFinite(lon1Deg) ||
    !Number.isFinite(lat2Deg) ||
    !Number.isFinite(lon2Deg)
  ) {
    return 0;
  }
  const dLat = (lat2Deg - lat1Deg) * DEG_TO_RAD;
  const dLon = (lon2Deg - lon1Deg) * DEG_TO_RAD;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1Deg * DEG_TO_RAD) * Math.cos(lat2Deg * DEG_TO_RAD) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_M * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
}

/**
 * Local tangent-plane equirectangular projection centered on `(originLatDeg, originLonDeg)`.
 * Returns SVG viewport coordinates `{ x, y, eastMeters, northMeters }`.
 */
export function projectLocalEquirectangular(
  latDeg,
  lonDeg,
  originLatDeg,
  originLonDeg,
  metersPerPx,
  width,
  height,
) {
  const mpp = Number.isFinite(metersPerPx) && metersPerPx > 0 ? metersPerPx : 1;
  const clampedOriginLat = Math.max(-85, Math.min(85, Number(originLatDeg) || 0));
  const cosLat = Math.cos(clampedOriginLat * DEG_TO_RAD);
  let dLon = (Number(lonDeg) || 0) - (Number(originLonDeg) || 0);
  if (dLon > 180) dLon -= 360;
  if (dLon < -180) dLon += 360;
  const dLat = (Number(latDeg) || 0) - (Number(originLatDeg) || 0);
  const northMeters = dLat * DEG_TO_RAD * EARTH_RADIUS_M;
  const eastMeters = dLon * DEG_TO_RAD * EARTH_RADIUS_M * cosLat;
  return {
    x: width / 2 + eastMeters / mpp,
    y: height / 2 - northMeters / mpp,
    eastMeters,
    northMeters,
  };
}

export function metersToPx(meters, metersPerPx) {
  if (!Number.isFinite(meters) || meters <= 0) return 0;
  if (!Number.isFinite(metersPerPx) || metersPerPx <= 0) return 0;
  return meters / metersPerPx;
}

/**
 * Choose an automatic meters-per-pixel scale fitting all points + accuracy radius cleanly.
 */
export function chooseMapScaleMetersPerPx(points, hAccMeters, width, height, zoomFactor = 1.0) {
  const safeW = Math.max(120, Number(width) || 760);
  const safeH = Math.max(120, Number(height) || 440);
  const halfSpanPx = Math.min(safeW, safeH) * 0.38;
  const pts = Array.isArray(points) ? points : [];
  let maxRadiusM = Math.max(25, (Number.isFinite(hAccMeters) ? hAccMeters : 0) * 2.5);
  if (pts.length >= 2) {
    const origin = pts[pts.length - 1];
    for (const pt of pts) {
      const d = haversineMeters(origin.lat, origin.lon, pt.lat, pt.lon);
      if (d * 1.25 > maxRadiusM) maxRadiusM = d * 1.25;
    }
  }
  const baseMpp = maxRadiusM / halfSpanPx;
  const zf = Number.isFinite(zoomFactor) && zoomFactor > 0 ? zoomFactor : 1.0;
  return Math.min(500, Math.max(0.1, baseMpp * zf));
}

export function formatNiceScaleBar(metersPerPx, targetPx = 110) {
  const mpp = Number.isFinite(metersPerPx) && metersPerPx > 0 ? metersPerPx : 1;
  const rawMeters = mpp * targetPx;
  const steps = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000, 20000, 50000];
  let best = steps[steps.length - 1];
  for (const s of steps) {
    if (s >= rawMeters * 0.65) {
      best = s;
      break;
    }
  }
  const px = Math.max(24, Math.min(180, best / mpp));
  const label = best >= 1000 ? `${best / 1000} km` : `${best} m`;
  return { meters: best, px, label };
}
