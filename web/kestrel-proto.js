// SPDX-License-Identifier: Apache-2.0 OR MIT
// Kestrel Console — Wire, KS-BLE-1 Piconet, CBOR, and Serial Telemetry Codecs
// Zero external dependencies; works identically in browsers (ES modules) and Node.js tests.

export const BLE_MAX_FRAME_LEN = 512;
// RFC-0006 KSLA v2 / KSLF authenticated BLE envelope overhead (37 B) around a 512 B wire frame.
export const BLE_AUTH_MAX_FRAME_LEN = 549;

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
};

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
  if (bytes.length === 0 || bytes.length > BLE_AUTH_MAX_FRAME_LEN) throw new Error("invalid BLE frame len");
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
    this.buf = new Uint8Array(BLE_AUTH_MAX_FRAME_LEN);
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
      if (field === 0 || field > BLE_AUTH_MAX_FRAME_LEN || payload.length > field) {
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
 * Detect a KS-BLE-1 KSLF authenticated link-layer envelope (`"KSLF"` magic, >= 37 B).
 */
export function decodeKslfSummary(raw) {
  const bytes = new Uint8Array(raw);
  if (
    bytes.length >= 37 &&
    bytes[0] === 0x4b &&
    bytes[1] === 0x53 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = dv.getUint8(4);
    const flags = dv.getUint8(5);
    const seq = dv.getUint32(6, true);
    return { magic: "KSLF", version, flags, seq, totalLen: bytes.length };
  }
  return null;
}

/**
 * Decode RFC-0002 26-byte Kestrel v1 wire FrameHeader.
 */
export function decodeKestrelHeader(raw) {
  const bytes = new Uint8Array(raw);
  if (bytes.length < 26) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const hopLimit = dv.getUint8(0) & 0x0f;
  const transitFlags = dv.getUint8(1);
  const nextHop = dv.getUint16(2, true);
  const relayId = dv.getUint16(4, true);
  const verType = dv.getUint8(6);
  const version = (verType >> 4) & 0x0f;
  if (version !== 1) return null;
  const frameType = verType & 0x0f;
  if (frameType > 5) return null;
  const imm = dv.getUint8(7);
  const hopStart = imm & 0x07;
  if (hopLimit > hopStart) return null;
  const wantAck = (imm & 0x08) !== 0;
  const okToBridge = (imm & 0x10) !== 0;
  const isBroadcast = (imm & 0x20) !== 0;
  const qosClass = (imm >> 6) & 0x03;
  const srcId = bytesToHex(bytes.subarray(8, 16));
  const dstTag = bytesToHex(bytes.subarray(16, 20));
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

export function formatUtcOffset(offsetMin) {
  const neg = offsetMin < 0;
  const abs = Math.abs(Math.trunc(offsetMin || 0));
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `${neg ? "-" : "+"}${hh}:${mm}`;
}

export function sanitizeUtcOffset(v) {
  const s = String(v || "").trim();
  return /^[+-]\d{2}:\d{2}$/.test(s) ? s : "+00:00";
}
