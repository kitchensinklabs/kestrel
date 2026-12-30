// SPDX-License-Identifier: Apache-2.0 OR MIT
// Kestrel Console — Companion Web SPA Controller
// Supports Web Serial (USB-CDC), Web Bluetooth (KS-BLE-1), Live Multi-Mesh Simulator,
// Dark & Light themes, SVG Mesh/Piconet Topology, RFC-0006 Bridge Policy Studio,
// SX1262 RX Watchdog live sparkline, and embedded Geo-TZ clock sync.

import {
  BLE_CHANNEL_AUTH_WIRE,
  KS_BLE_UUIDS,
  BleChunkReassembler,
  chooseMapScaleMetersPerPx,
  decodeKestrelHeader,
  decodeKslfSummary,
  decodePiconetInfo,
  familyMeta,
  formatNiceScaleBar,
  formatUtcOffset,
  haversineMeters,
  metersToPx,
  parseGnssReply,
  parseOpenRxLog,
  parseSerialLine,
  projectLocalEquirectangular,
  sanitizeGnssState,
  sanitizeUtcOffset,
  stripBidiControls,
  trustMeta,
} from "./kestrel-proto.js";

const VALID_REGIONS = new Set(["us915", "eu868", "eu868_1", "au915", "bench"]);

function readStoredTheme() {
  try {
    return typeof localStorage !== "undefined" ? (localStorage.getItem("kestrel_theme") || "dark") : "dark";
  } catch {
    return "dark";
  }
}

function writeStoredTheme(theme) {
  try {
    if (typeof localStorage !== "undefined") localStorage.setItem("kestrel_theme", theme);
  } catch {}
}

const state = {
  transport: "none", // "none" | "serial" | "ble" | "sim"
  theme: readStoredTheme(),
  activeView: "chat",
  chatFilter: "all",
  chatSearch: "",
  selectedMsgId: null,
  selectedPeerId: null,
  openSos: {
    entries: [],
    alarmActive: false,
  },

  node: {
    board: "—",
    build: "",
    flavour: "",
    node_id: "—",
    role: "—",
    epoch: 0,
    kenc: false,
    uptime_ms: 0,
    ui_page: 0,
    theme: "dark",
    chat_filter: "all",
  },
  radio: {
    ok: false,
    region: "—",
    region_set: false,
    tx_ok: false,
    duty_pm: 100,
    silicon: "—",
    freq_hz: 0,
    sf: 0,
    bw_khz: 0,
    cr: 0,
    sync: "—",
    tx_dbm: null,
    tx_out_tenths: null,
    pa_gain_tenths: 0,
    tx_max_drive_dbm: 14,
    tx: 0,
    rx: 0,
    relay: 0,
    crc_err: 0,
    rssi: 0,
    snr10: 0,
    wd_base2: 0,
    wd_inst2: 0,
    wd_floor: 0,
    wd_pre: 0,
    wd_deaf_ms: 0,
  },
  geotz: {
    has_coords: false,
    lat_e5: 0,
    lon_e5: 0,
    offset_min: 0,
    utc: "+00:00",
    dst: false,
    manual: false,
    hh: -1,
    mm: -1,
  },
  gnss: sanitizeGnssState(null),
  map: {
    breadcrumbs: [],
    maxBreadcrumbs: 200,
    zoomFactor: 1.0,
    // Typed peer-position rendering model (empty until RFC-0002 §4.2 lands with consent).
    peerPositions: [],
  },
  ble: {
    connected: false,
    only: false,
    hub: false,
    slots_max: 4,
    verified: 0,
    bridge_en: false,
    bridge_used_ms: 0,
    bridge_cap_ms: 0,
    uplink_en: false,
    uplink_up: false,
    uplink_verified: false,
    uplink_target: "",
    tx: 0,
    rx: 0,
    peers: [],
  },
  bridge: { opaque: false, master: false, allow: 0, drop: 0, rules: [] },
  peers: [],
  messages: [],
  rssiHistory: [],
  consoleLines: [],
};

// Active I/O handles
let serialPort = null;
let serialReader = null;
let serialWriter = null;
let serialPollTimer = null;
let bleDevice = null;
let bleTxChar = null;
let bleRxChar = null;
let bleSeq = 0;
const bleReassembler = new BleChunkReassembler();
let simTimer = null;
let msgSeqCounter = 1;

const $ = (id) => document.getElementById(id);

const SVG_NS = "http://www.w3.org/2000/svg";

function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "className") node.className = String(v);
      else if (k === "style" && typeof v === "string") node.setAttribute("style", v);
      else if (k === "text") node.textContent = String(v);
      else if (k === "value") node.value = String(v);
      else if (k === "type") node.type = String(v);
      else node.setAttribute(k, String(v));
    }
  }
  for (const ch of children.flat()) {
    if (ch === undefined || ch === null || ch === false) continue;
    if (typeof ch === "string" || typeof ch === "number") {
      node.appendChild(document.createTextNode(String(ch)));
    } else {
      node.appendChild(ch);
    }
  }
  return node;
}

function svgEl(tag, attrs = null, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "text") node.textContent = String(v);
      else node.setAttribute(k, String(v));
    }
  }
  for (const ch of children.flat()) {
    if (ch === undefined || ch === null || ch === false) continue;
    if (typeof ch === "string" || typeof ch === "number") {
      node.appendChild(document.createTextNode(String(ch)));
    } else {
      node.appendChild(ch);
    }
  }
  return node;
}

function setChildren(parent, ...children) {
  if (!parent) return;
  if (typeof parent.replaceChildren === "function") {
    parent.replaceChildren(...children.flat().filter((c) => c !== undefined && c !== null && c !== false));
  } else {
    while (parent.firstChild) parent.removeChild(parent.firstChild);
    for (const ch of children.flat()) {
      if (ch === undefined || ch === null || ch === false) continue;
      parent.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
    }
  }
}

function applyTheme(theme) {
  state.theme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", state.theme);
  writeStoredTheme(state.theme);
  const btn = $("btnTheme");
  if (btn) btn.textContent = state.theme === "dark" ? "Light" : "Dark";
  renderSparkline();
  renderTopology();
}

function logConsole(line) {
  const ts = new Date().toTimeString().slice(0, 8);
  state.consoleLines.push(`[${ts}] ${line}`);
  if (state.consoleLines.length > 300) state.consoleLines.shift();
  $("consoleCount").textContent = String(state.consoleLines.length);
  const el = $("consoleLog");
  el.textContent = state.consoleLines.join("\n");
  el.scrollTop = el.scrollHeight;
}

function setConnectionUi(mode, label) {
  state.transport = mode;
  $("connText").textContent = label;
  const dot = $("connDot");
  dot.className = "dot" + (mode === "serial" || mode === "sim" ? " ok" : mode === "ble" ? " ble" : "");
  $("btnDisconnect").disabled = mode === "none";
}

function pushMessage(msg) {
  const entry = {
    id: msgSeqCounter++,
    time: msg.time || new Date().toTimeString().slice(0, 5),
    kind: msg.kind || "group_rx",
    fam: msg.fam ?? 0,
    net: msg.net || familyMeta(msg.fam ?? 0).short,
    tier: msg.tier ?? 0,
    ble: Boolean(msg.ble),
    hops: msg.hops ?? 0,
    rssi: msg.rssi ?? 0,
    snr10: msg.snr10 ?? 0,
    ack: msg.ack ?? 0,
    from: msg.from || "SELF",
    text: msg.text || "",
    okToBridge: Boolean(msg.okToBridge),
  };
  state.messages.push(entry);
  if (state.messages.length > 200) state.messages.shift();
  renderHeader();
  renderChat();
}

function recordRssiPoint(instDbm, baseDbm) {
  if (!Number.isFinite(instDbm)) return;
  state.rssiHistory.push({
    inst: instDbm,
    base: Number.isFinite(baseDbm) && baseDbm !== 0 ? baseDbm : instDbm - 1.5,
  });
  if (state.rssiHistory.length > 80) state.rssiHistory.shift();
  renderSparkline();
}

function finiteNum(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function safePeerId(v) {
  const s = String(v || "").trim();
  return /^[0-9a-fA-F]{1,16}$/.test(s) ? s.toLowerCase() : "";
}

function applyJsonState(obj) {
  if (!obj || typeof obj !== "object") return;
  state.node = {
    board: typeof obj.board === "string" ? obj.board.slice(0, 48) : state.node.board,
    build: typeof obj.build === "string" ? obj.build.slice(0, 16) : state.node.build,
    flavour: typeof obj.flavour === "string" ? obj.flavour.slice(0, 20) : state.node.flavour,
    node_id: safePeerId(obj.node_id) || state.node.node_id,
    role: typeof obj.role === "string" ? obj.role.slice(0, 24) : state.node.role,
    epoch: finiteNum(obj.epoch, state.node.epoch),
    kenc: Boolean(obj.kenc),
    uptime_ms: finiteNum(obj.uptime_ms, 0),
    ui_page: finiteNum(obj.ui_page, 0),
    theme: obj.theme === "light" ? "light" : "dark",
    chat_filter: typeof obj.chat_filter === "string" ? obj.chat_filter.slice(0, 16) : "all",
  };
  if (obj.radio && typeof obj.radio === "object") {
    state.radio = {
      ...state.radio,
      ok: Boolean(obj.radio.ok ?? state.radio.ok),
      region: typeof obj.radio.region === "string" ? obj.radio.region.slice(0, 20) : state.radio.region,
      region_set: obj.radio.region_set !== undefined ? Boolean(obj.radio.region_set) : state.radio.region_set,
      tx_ok: obj.radio.tx_ok !== undefined ? Boolean(obj.radio.tx_ok) : state.radio.tx_ok,
      duty_pm: finiteNum(obj.radio.duty_pm, state.radio.duty_pm),
      silicon: typeof obj.radio.silicon === "string" ? obj.radio.silicon.slice(0, 24) : state.radio.silicon,
      freq_hz: finiteNum(obj.radio.freq_hz, state.radio.freq_hz),
      sf: finiteNum(obj.radio.sf, state.radio.sf),
      bw_khz: finiteNum(obj.radio.bw_khz, state.radio.bw_khz),
      cr: finiteNum(obj.radio.cr, state.radio.cr),
      sync: typeof obj.radio.sync === "string" ? obj.radio.sync.slice(0, 12) : state.radio.sync,
      tx_dbm: Number.isFinite(Number(obj.radio.tx_drive_dbm ?? obj.radio.tx_dbm))
        ? Number(obj.radio.tx_drive_dbm ?? obj.radio.tx_dbm)
        : state.radio.tx_dbm,
      tx_out_tenths: Number.isFinite(Number(obj.radio.tx_out_tenths))
        ? Number(obj.radio.tx_out_tenths)
        : state.radio.tx_out_tenths,
      pa_gain_tenths: finiteNum(obj.radio.pa_gain_tenths, state.radio.pa_gain_tenths),
      tx_max_drive_dbm: finiteNum(obj.radio.tx_max_drive_dbm, state.radio.tx_max_drive_dbm),
      tx: finiteNum(obj.radio.tx, state.radio.tx),
      rx: finiteNum(obj.radio.rx, state.radio.rx),
      relay: finiteNum(obj.radio.relay, state.radio.relay),
      crc_err: finiteNum(obj.radio.crc_err, state.radio.crc_err),
      rssi: finiteNum(obj.radio.rssi, state.radio.rssi),
      snr10: finiteNum(obj.radio.snr10, state.radio.snr10),
      wd_base2: finiteNum(obj.radio.wd_base2, state.radio.wd_base2),
      wd_inst2: finiteNum(obj.radio.wd_inst2, state.radio.wd_inst2),
      wd_floor: finiteNum(obj.radio.wd_floor, state.radio.wd_floor),
      wd_pre: finiteNum(obj.radio.wd_pre, state.radio.wd_pre),
      wd_deaf_ms: finiteNum(obj.radio.wd_deaf_ms, state.radio.wd_deaf_ms),
    };
    if (state.radio.wd_inst2) {
      recordRssiPoint(state.radio.wd_inst2 / 2, state.radio.wd_base2 ? state.radio.wd_base2 / 2 : 0);
    } else if (state.radio.rssi) {
      recordRssiPoint(state.radio.rssi, state.radio.rssi - 8);
    }
  }
  if (obj.geotz && typeof obj.geotz === "object") {
    const rawHasCoords = Boolean(obj.geotz.has_coords ?? state.geotz.has_coords);
    const rawLat =
      obj.geotz.lat_e5 !== undefined ? finiteNum(obj.geotz.lat_e5, Number.NaN) : state.geotz.lat_e5;
    const rawLon =
      obj.geotz.lon_e5 !== undefined ? finiteNum(obj.geotz.lon_e5, Number.NaN) : state.geotz.lon_e5;
    const coordsInRange =
      rawHasCoords &&
      Number.isFinite(rawLat) &&
      Number.isFinite(rawLon) &&
      rawLat >= -9_000_000 &&
      rawLat <= 9_000_000 &&
      rawLon >= -18_000_000 &&
      rawLon <= 18_000_000;
    state.geotz = {
      has_coords: coordsInRange,
      lat_e5: coordsInRange ? Math.trunc(rawLat) : 0,
      lon_e5: coordsInRange ? Math.trunc(rawLon) : 0,
      offset_min: finiteNum(obj.geotz.offset_min, state.geotz.offset_min),
      utc: obj.geotz.utc !== undefined ? sanitizeUtcOffset(obj.geotz.utc) : state.geotz.utc,
      dst: Boolean(obj.geotz.dst ?? state.geotz.dst),
      manual: Boolean(obj.geotz.manual ?? state.geotz.manual),
      hh: finiteNum(obj.geotz.hh, state.geotz.hh),
      mm: finiteNum(obj.geotz.mm, state.geotz.mm),
    };
  }
  if (obj.gnss && typeof obj.gnss === "object") {
    state.gnss = sanitizeGnssState(obj.gnss, state.gnss);
  }
  if (state.geotz.has_coords) {
    recordBreadcrumb(
      state.geotz.lat_e5 / 1e5,
      state.geotz.lon_e5 / 1e5,
      state.gnss.hacc_mm > 0 ? state.gnss.hacc_mm / 1000 : 0,
    );
  }
  if (obj.ble && typeof obj.ble === "object") {
    const rawTarget = safePeerId(obj.ble.uplink_target);
    state.ble = {
      connected: Boolean(obj.ble.connected),
      only: Boolean(obj.ble.only ?? state.ble.only),
      hub: Boolean(obj.ble.hub ?? state.ble.hub),
      slots_max: finiteNum(obj.ble.slots_max, 4),
      verified: finiteNum(obj.ble.verified, 0),
      bridge_en: Boolean(obj.ble.bridge_en ?? state.ble.bridge_en),
      bridge_used_ms: finiteNum(obj.ble.bridge_used_ms, state.ble.bridge_used_ms),
      bridge_cap_ms: finiteNum(obj.ble.bridge_cap_ms, state.ble.bridge_cap_ms),
      uplink_en: Boolean(obj.ble.uplink_en ?? state.ble.uplink_en),
      uplink_up: Boolean(obj.ble.uplink_up ?? state.ble.uplink_up),
      uplink_verified: Boolean(obj.ble.uplink_verified ?? state.ble.uplink_verified),
      uplink_target: rawTarget.length === 16 ? rawTarget : "",
      tx: finiteNum(obj.ble.tx, 0),
      rx: finiteNum(obj.ble.rx, 0),
      peers: Array.isArray(obj.ble.peers) ? obj.ble.peers.slice(0, 16) : [],
    };
  }
  if (obj.bridge && typeof obj.bridge === "object") {
    const rawRules = Array.isArray(obj.bridge.rules) ? obj.bridge.rules.slice(0, 16) : [];
    state.bridge = {
      opaque: Boolean(obj.bridge.opaque),
      master: Boolean(obj.bridge.master),
      allow: finiteNum(obj.bridge.allow, 0),
      drop: finiteNum(obj.bridge.drop, 0),
      rules: rawRules.map((r) => ({
        id: finiteNum(r.id, 0),
        en: r.en === undefined ? true : Boolean(r.en),
        sf: finiteNum(r.sf, 0),
        st: typeof r.st === "string" ? r.st.slice(0, 16) : "",
        df: finiteNum(r.df, 0),
        dt: typeof r.dt === "string" ? r.dt.slice(0, 16) : "",
        kinds: finiteNum(r.kinds, 0),
        tier: Math.min(3, Math.max(0, finiteNum(r.tier, 3))),
        hops: finiteNum(r.hops, 1),
        rate: finiteNum(r.rate, 1),
      })),
    };
  }
  if (Array.isArray(obj.peers)) {
    state.peers = obj.peers
      .slice(0, 64)
      .map((p) => {
        const id = safePeerId(p && p.id);
        if (!id) return null;
        return {
          id,
          ep: finiteNum(p.ep, 0),
          nh: finiteNum(p.nh, 0),
          dm: Boolean(p.dm),
          sas: Math.min(999999, Math.max(0, finiteNum(p.sas, 0))),
          pin: Boolean(p.pin),
          ble: Boolean(p.ble),
        };
      })
      .filter(Boolean);
  }

  if (Array.isArray(obj.chat) && state.messages.length === 0 && obj.chat.length > 0) {
    for (const c of obj.chat.slice(0, 64)) {
      pushMessage({
        kind: typeof c.tag === "string" ? c.tag : "chat",
        fam: finiteNum(c.fam, 0),
        net: typeof c.net === "string" ? c.net.slice(0, 16) : "KS",
        tier: Math.min(3, Math.max(0, finiteNum(c.tier, 0))),
        ble: Boolean(c.ble),
        hops: finiteNum(c.hops, 0),
        rssi: finiteNum(c.rssi, 0),
        snr10: finiteNum(c.snr10, 0),
        ack: finiteNum(c.ack, 0),
        from: typeof c.src === "string" ? c.src.slice(0, 32) : "?",
        text: typeof c.text === "string" ? c.text.slice(0, 256) : "",
      });
    }
  }
  renderAll();
}

function handleParsedSerial(parsed) {
  if (!parsed) return;
  if (parsed.source === "json") {
    const d = parsed.data;
    if (!d || typeof d !== "object") return;
    if (d.type === "state") {
      applyJsonState(d);
    } else if (d.type === "event") {
      pushMessage({
        kind: typeof d.kind === "string" ? d.kind.slice(0, 24) : "event",
        fam: finiteNum(d.fam, 0),
        net: typeof d.tag === "string" ? d.tag.slice(0, 16) : "KS",
        tier: Math.min(3, Math.max(0, finiteNum(d.tier, 3))),
        ble: d.transport === "BLE",
        hops: finiteNum(d.hops, 0),
        rssi: finiteNum(d.rssi, 0),
        snr10: finiteNum(d.snr10, 0),
        from: typeof d.from === "string" ? d.from.slice(0, 32) : "?",
        text: typeof d.text === "string" ? d.text.slice(0, 256) : "",
      });
    }
    return;
  }
  if (parsed.source === "log") {
    const { tag, kv, line } = parsed;
    if (
      tag === "ERR" &&
      typeof line === "string" &&
      line.startsWith("[KESTREL ERR] plaintext_cli_disabled")
    ) {
      if (serialPollTimer) { clearInterval(serialPollTimer); serialPollTimer = null; }
      setConnectionUi("serial", "USB Serial · Prod (use kestrel-cli Noise_XX)");
      logConsole("[KESTREL PROD] Production board refuses plaintext CLI (`plaintext_cli_disabled`). Use authenticated `kestrel-cli` Noise_XX companion over USB, or flash a `bench-dev` build for direct browser serial control.");
      return;
    }
    if (tag === "BOOT") {
      state.node.board = typeof kv.board === "string" ? kv.board.slice(0, 48) : state.node.board;
      const bootId = safePeerId(kv.node_id);
      if (bootId) state.node.node_id = bootId;
      state.node.epoch = finiteNum(kv.epoch, 0);
      state.node.role = typeof kv.role === "string" ? kv.role.slice(0, 24) : state.node.role;
      state.node.kenc = kv.kenc_flash === "true";
      state.radio.silicon = typeof kv.silicon === "string" ? kv.silicon.slice(0, 24) : state.radio.silicon;
      state.radio.ok = kv.radio_ok === "true";
      if (kv.txpwr !== undefined && Number.isFinite(Number(kv.txpwr))) {
        state.radio.tx_dbm = Number(kv.txpwr);
      }
      if (kv.txpwr_out !== undefined && Number.isFinite(Number(kv.txpwr_out))) {
        const outT = Math.round(Number(kv.txpwr_out) * 10);
        state.radio.tx_out_tenths = outT;
        if (state.radio.tx_dbm !== null) {
          state.radio.pa_gain_tenths = outT - state.radio.tx_dbm * 10;
        }
      }
      renderAll();
    } else if (tag === "OPEN_RX") {
      const rec = parseOpenRxLog(parsed);
      if (rec) {
        state.openSos.entries.unshift({
          ...rec,
          ts: Date.now(),
        });
        if (state.openSos.entries.length > 64) {
          state.openSos.entries.length = 64;
        }
        if (rec.alarm) {
          state.openSos.alarmActive = true;
        }
        renderOpenSos();
      }
    } else if (tag === "TXPWR") {
      if (kv.drive !== undefined && Number.isFinite(Number(kv.drive))) {
        state.radio.tx_dbm = Number(kv.drive);
      }
      if (kv.out !== undefined && Number.isFinite(Number(kv.out))) {
        state.radio.tx_out_tenths = Math.round(Number(kv.out) * 10);
      }
      if (kv.max_drive !== undefined && Number.isFinite(Number(kv.max_drive))) {
        state.radio.tx_max_drive_dbm = Number(kv.max_drive);
      }
      renderAll();
    } else if (tag === "DM_TX") {
      // Attach emitted `(epoch, seq)` to the most recent untracked outbound DM to this peer
      // so SACK ACK_RX lines can mark exact acknowledged sequences (preserving missing gaps).
      const p4 = (kv.to || "").slice(0, 4).toUpperCase();
      const dmEpoch = kv.epoch !== undefined ? Number(kv.epoch) : NaN;
      const dmSeq = kv.seq !== undefined ? Number(kv.seq) : NaN;
      if (Number.isFinite(dmSeq) && dmSeq > 0) {
        for (let i = state.messages.length - 1; i >= 0; i--) {
          const m = state.messages[i];
          if (m.ack === 1 && m.dmSeq === undefined && (!p4 || m.from.toUpperCase().startsWith(p4))) {
            m.dmEpoch = Number.isFinite(dmEpoch) ? dmEpoch : 0;
            m.dmSeq = dmSeq;
            break;
          }
        }
      }
    } else if (tag === "ACK_RX") {
      // Mark outbound DM message(s) to that peer as verified ACK (supports 16-bit SACK).
      const p4 = (kv.from || "").slice(0, 4).toUpperCase();
      const ackEpoch = kv.ack_epoch !== undefined ? Number(kv.ack_epoch) : NaN;
      const ackSeq = kv.ack_seq !== undefined ? Number(kv.ack_seq) : NaN;
      const sack = kv.sack !== undefined ? parseInt(String(kv.sack), 16) : 0;
      let markedBySeq = false;
      if (Number.isFinite(ackSeq) && ackSeq > 0) {
        for (let i = state.messages.length - 1; i >= 0; i--) {
          const m = state.messages[i];
          if (m.ack !== 1 || (p4 && !m.from.toUpperCase().startsWith(p4))) continue;
          if (m.dmSeq === undefined) continue;
          if (Number.isFinite(ackEpoch) && m.dmEpoch && m.dmEpoch !== ackEpoch) continue;
          const isPrimary = m.dmSeq === ackSeq;
          const delta = ackSeq - m.dmSeq;
          const isSacked =
            Number.isFinite(sack) &&
            sack !== 0 &&
            delta >= 1 &&
            delta <= 16 &&
            ((sack >> (delta - 1)) & 1) !== 0;
          if (isPrimary || isSacked) {
            m.ack = 2;
            markedBySeq = true;
          }
        }
      }
      if (!markedBySeq) {
        // Prod/legacy fallback: mark up to `cleared` (default 1 when omitted) pending DMs.
        let remaining = kv.cleared !== undefined ? Math.max(0, Number(kv.cleared) || 0) : 1;
        for (let i = state.messages.length - 1; i >= 0 && remaining > 0; i--) {
          const m = state.messages[i];
          if (m.ack === 1 && (!p4 || m.from.toUpperCase().startsWith(p4))) {
            m.ack = 2;
            remaining--;
          }
        }
      }
      renderChat();
    } else if (tag === "BLE_UPLINK") {
      state.ble.uplink_en = kv.enabled === "true";
      state.ble.uplink_up = kv.connected === "true";
      const safeTgt = safePeerId(kv.target);
      if (safeTgt.length === 16) state.ble.uplink_target = safeTgt;
      renderAll();
    } else if (tag === "GNSS") {
      const parsedGnss = parseGnssReply(parsed.line);
      if (parsedGnss) {
        applyGnssTelemetry(parsedGnss);
        renderAll();
      }
    } else if (tag === "RX_WATCHDOG" && kv.inst_half_db) {
      const inst = Number(kv.inst_half_db) / 2;
      const base = Number(kv.baseline_half_db || 0) / 2;
      state.radio.wd_inst2 = Number(kv.inst_half_db);
      state.radio.wd_base2 = Number(kv.baseline_half_db || 0);
      state.radio.wd_floor = Number(kv.restarts_floor || 0);
      state.radio.wd_pre = Number(kv.restarts_preamble || 0);
      state.radio.wd_deaf_ms = Number(kv.deaf_ms || 0);
      recordRssiPoint(inst, base);
      renderRadio();
    }
  } else if (parsed.source === "raw") {
    const parsedGnss = parseGnssReply(parsed.line);
    if (parsedGnss) {
      applyGnssTelemetry(parsedGnss);
      renderAll();
    }
  }
}

function resetGnssAndMapSession() {
  state.gnss = sanitizeGnssState(null);
  state.geotz.has_coords = false;
  state.geotz.lat_e5 = 0;
  state.geotz.lon_e5 = 0;
  if ($("geoLat")) $("geoLat").value = "";
  if ($("geoLon")) $("geoLon").value = "";
  state.map.breadcrumbs.length = 0;
  state.map.peerPositions.length = 0;
  state.map.zoomFactor = 1.0;
}

function recordBreadcrumb(latDeg, lonDeg, haccMeters = 0) {
  if (!Number.isFinite(latDeg) || !Number.isFinite(lonDeg)) return false;
  if (latDeg < -90 || latDeg > 90 || lonDeg < -180 || lonDeg > 180) return false;
  const trail = state.map.breadcrumbs;
  if (trail.length > 0) {
    const prev = trail[trail.length - 1];
    if (haversineMeters(prev.lat, prev.lon, latDeg, lonDeg) < 2.0) {
      prev.hacc_m = Number.isFinite(haccMeters) && haccMeters >= 0 ? haccMeters : prev.hacc_m;
      return false;
    }
  }
  trail.push({
    lat: latDeg,
    lon: lonDeg,
    hacc_m: Number.isFinite(haccMeters) && haccMeters >= 0 ? haccMeters : 0,
    ts: Date.now(),
  });
  while (trail.length > state.map.maxBreadcrumbs) trail.shift();
  return true;
}

function applyGnssTelemetry(parsedGnss) {
  if (!parsedGnss) return;
  state.gnss = sanitizeGnssState(parsedGnss.gnss, state.gnss);
  if (parsedGnss.has_coords) {
    state.geotz.has_coords = true;
    state.geotz.lat_e5 = parsedGnss.lat_e5;
    state.geotz.lon_e5 = parsedGnss.lon_e5;
    if (parsedGnss.tz_min !== null) {
      state.geotz.offset_min = parsedGnss.tz_min;
      state.geotz.utc = formatUtcOffset(parsedGnss.tz_min);
    }
    recordBreadcrumb(
      parsedGnss.lat_e5 / 1e5,
      parsedGnss.lon_e5 / 1e5,
      state.gnss.hacc_mm > 0 ? state.gnss.hacc_mm / 1000 : 0,
    );
  }
}

async function sendCommand(cmd) {
  // Security (KST-01 / KST-11): strip CR/LF and control bytes to prevent serial command injection.
  const clean = String(cmd || "").replace(/[\r\n\x00-\x1f\x7f]+/g, " ").trim();
  if (!clean) return;
  logConsole(`> ${clean}`);
  if (state.transport === "serial" && serialWriter) {
    const data = new TextEncoder().encode(clean + "\n");
    await serialWriter.write(data);
    if (!clean.startsWith("json_state")) {
      setTimeout(() => sendCommand("json_state").catch(() => {}), 220);
    }
    return;
  }
  if (state.transport === "ble") {
    logConsole(
      `[BLE] Command "${clean}" not sent: KS-BLE-1 piconet links carry encrypted mesh frames only. Use USB Serial (bench-dev) or authenticated Noise_XX "kestrel-cli" over USB to configure production boards.`
    );
    return;
  }
  if (state.transport === "sim") {
    handleSimCommand(clean);
  }
}

// ---------------------------------------------------------------------------
// Transport 1: Web Serial (USB-CDC 115200 8N1)
// ---------------------------------------------------------------------------
async function connectSerial() {
  if (!("serial" in navigator)) {
    alert("Web Serial requires Chrome, Edge, or Brave on localhost or HTTPS.");
    return;
  }
  await disconnectAll();
  try {
    serialPort = await navigator.serial.requestPort();
    await serialPort.open({ baudRate: 115200 });
    serialWriter = serialPort.writable.getWriter();
    setConnectionUi("serial", "USB Serial · 115200");
    logConsole("Connected over Web Serial (115200 8N1)");

    const decoder = new TextDecoderStream();
    serialPort.readable.pipeTo(decoder.writable).catch(() => {});
    const reader = decoder.readable.getReader();
    serialReader = reader;

    // Read loop
    (async () => {
      let buf = "";
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let nl;
          while ((nl = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, nl).replace(/\r$/, "");
            buf = buf.slice(nl + 1);
            if (line.trim()) {
              logConsole(line);
              try {
                handleParsedSerial(parseSerialLine(line));
              } catch (parseErr) {
                logConsole(`[SERIAL PARSE ERR] ${parseErr.message || parseErr}`);
              }
            }
          }
        }
      } catch (e) {
        logConsole(`Serial closed: ${e.message || e}`);
      } finally {
        if (state.transport === "serial" && serialReader === reader) {
          await disconnectAll();
        }
      }
    })();

    await sendCommand("json_state");
    serialPollTimer = setInterval(() => {
      if (state.transport === "serial") sendCommand("json_state").catch(() => {});
    }, 2500);
  } catch (e) {
    logConsole(`Serial connect failed: ${e.message || e}`);
    await disconnectAll();
  }
}

// ---------------------------------------------------------------------------
// Transport 2: Web Bluetooth (KS-BLE-1 GATT Piconet)
// ---------------------------------------------------------------------------
async function connectBle() {
  if (!("bluetooth" in navigator)) {
    alert("Web Bluetooth requires Chrome, Edge, or Brave on localhost or HTTPS.");
    return;
  }
  await disconnectAll();
  try {
    bleDevice = await navigator.bluetooth.requestDevice({
      filters: [{ services: [KS_BLE_UUIDS.service] }],
      optionalServices: [KS_BLE_UUIDS.service],
    });
    bleDevice.addEventListener("gattserverdisconnected", () => {
      logConsole("BLE KS-BLE-1 disconnected");
      state.ble.connected = false;
      state.ble.hub = false;
      bleDevice = null;
      bleTxChar = null;
      bleRxChar = null;
      bleReassembler.reset();
      resetGnssAndMapSession();
      setConnectionUi("none", "Disconnected");
      renderAll();
    });
    const server = await bleDevice.gatt.connect();
    const svc = await server.getPrimaryService(KS_BLE_UUIDS.service);
    const infoChar = await svc.getCharacteristic(KS_BLE_UUIDS.info);
    const infoVal = await infoChar.readValue();
    const info = decodePiconetInfo(infoVal);

    bleTxChar = await svc.getCharacteristic(KS_BLE_UUIDS.tx);
    bleRxChar = await svc.getCharacteristic(KS_BLE_UUIDS.rx);
    await bleRxChar.startNotifications();
    bleRxChar.addEventListener("characteristicvaluechanged", (ev) => {
      try {
        const res = bleReassembler.push(ev.target.value, Date.now());
        if (!res) return;
        state.ble.rx++;
        const kslf = res.channel === BLE_CHANNEL_AUTH_WIRE ? decodeKslfSummary(res.frame) : null;
        const hdr = kslf ? kslf.innerHeader : decodeKestrelHeader(res.frame);
        if (kslf) {
          const senderTag = hdr ? hdr.srcId.slice(0, 4).toUpperCase() : "BLE";
          logConsole(`[KS-BLE-1 RX] KSLF v${kslf.version} seq=${kslf.seq} len=${kslf.totalLen} B (unverified by console)`);
          pushMessage({
            kind: "ble_kslf",
            fam: 0,
            net: "KS",
            tier: 3,
            ble: true,
            hops: hdr ? hdr.hopsTaken : 0,
            rssi: 0,
            from: senderTag,
            text: `[KS-BLE-1 KSLF v${kslf.version}] ${kslf.totalLen} B unverified (console)`,
            okToBridge: hdr ? hdr.okToBridge : false,
          });
        } else if (hdr) {
          logConsole(`[KS-BLE-1 RX] ${hdr.frameTypeName} src=${hdr.srcId} ep=${hdr.epoch} seq=${hdr.seq} len=${res.frame.length} (unverified by console)`);
          pushMessage({
            kind: hdr.frameTypeName.toLowerCase(),
            fam: 0,
            net: "KS",
            tier: 3,
            ble: true,
            hops: hdr.hopsTaken,
            rssi: 0,
            from: hdr.srcId.slice(0, 4).toUpperCase(),
            text: `[KS-BLE-1 ${hdr.frameTypeName}] ${res.frame.length} B unverified (console)`,
            okToBridge: hdr.okToBridge,
          });
        }
        renderAll();
      } catch (err) {
        logConsole(`[KS-BLE-1 ERR] ${err.message}`);
      }
    });

    state.node.board = bleDevice.name || "KS-BLE-1 Node";
    state.node.node_id = info.nodeId;
    state.node.role = info.roles.join("+") || "piconet";
    state.ble.connected = true;
    state.ble.hub = Boolean(bleDevice.name && (bleDevice.name.startsWith("KS-TDONG") || bleDevice.name.startsWith("KS-T3S3") || bleDevice.name.startsWith("KS-DONGLE")));
    setConnectionUi("ble", `BLE · ${bleDevice.name || info.nodeId.slice(0, 8)}`);
    logConsole(`Connected KS-BLE-1 (${bleDevice.name || "hub"}): node_id=${info.nodeId} roles=[${info.roles.join(",")}] max_frame=${info.maxFrameLen}`);
    renderAll();
  } catch (e) {
    logConsole(`BLE connect failed: ${e.message || e}`);
    await disconnectAll();
  }
}

// ---------------------------------------------------------------------------
// Transport 3: Interactive Multi-Mesh Live Demo Simulator
// ---------------------------------------------------------------------------
function startSimulator() {
  disconnectAll().then(() => {
    setConnectionUi("sim", "Live Simulator");
    state.messages = [];
    state.rssiHistory = [];
    const now = new Date();
    const simState = {
      type: "state",
      board: "t-display-p4",
      node_id: "cbff8051a73113ec",
      role: "client",
      epoch: 142,
      kenc: true,
      uptime_ms: 842100,
      theme: state.theme,
      ui_page: 1,
      chat_filter: "all",
      radio: {
        ok: true,
        region: "US915",
        region_set: true,
        tx_ok: true,
        silicon: "SX1262",
        freq_hz: 917250000,
        sf: 9,
        bw_khz: 500,
        cr: 5,
        sync: "0x5464",
        tx_dbm: 8,
        tx_drive_dbm: 8,
        tx_out_tenths: 80,
        pa_gain_tenths: 0,
        tx_max_drive_dbm: 14,
        tx: 47,
        rx: 129,
        relay: 19,
        crc_err: 1,
        rssi: -52,
        snr10: 112,
        wd_base2: -194,
        wd_inst2: -192,
        wd_floor: 0,
        wd_pre: 0,
        wd_deaf_ms: 0,
      },
      geotz: {
        has_coords: true,
        lat_e5: 3780440,
        lon_e5: -12227120,
        offset_min: -480,
        utc: "-08:00",
        dst: false,
        manual: false,
        hh: now.getHours(),
        mm: now.getMinutes(),
      },
      gnss: {
        ubx: true,
        fix: 3,
        fix_ok: true,
        sv: 14,
        hacc_mm: 1850,
        spoof: "ok",
        jam: "ok",
        jam_ind: 14,
        rx_err: 0,
        rx_ovf: 0,
        baud: 115200,
        rx_ring_ovf: 0,
        alt_m: 18,
        spd_cms: 1250,
        hdg_d10: 625,
      },
      ble: {
        connected: true,
        only: false,
        hub: false,
        verified: 1,
        bridge_en: false,
        bridge_used_ms: 0,
        bridge_cap_ms: 72000,
        uplink_en: false,
        uplink_up: false,
        uplink_verified: false,
        uplink_target: "",
        tx: 28,
        rx: 34,
        peers: [
          { slot: 0, id: "4a91e0b27c3d1108", verified: true, roles: 5, gw_mask: 6, rssi: -44 },
        ],
      },
      bridge: {
        opaque: true,
        master: true,
        allow: 14,
        drop: 3,
        rules: [
          { id: 0, en: true, sf: 1, st: "LongFast", df: 0, dt: "ks-bench", kinds: 1, tier: 2, hops: 1, rate: 10 },
          { id: 1, en: true, sf: 2, st: "bay-mesh", df: 0, dt: "ks-bench", kinds: 1, tier: 1, hops: 1, rate: 15 },
          { id: 2, en: true, sf: 0, st: "ks-bench", df: 2, dt: "bay-mesh", kinds: 1, tier: 1, hops: 1, rate: 10 },
        ],
      },
      peers: [
        { id: "2be498e8d701046d", ep: 88, nh: 0, pin: true, dm: true, sas: 418902, ble: false },
        { id: "4a91e0b27c3d1108", ep: 61, nh: 0, pin: true, dm: true, sas: 773104, ble: true },
        { id: "91d044f1c802aa7e", ep: 19, nh: 0x2be4, pin: false, dm: false, sas: -1, ble: false },
      ],
    };
    applyJsonState(simState);
    for (let i = 0; i < 36; i++) {
      recordRssiPoint(-96.5 + (Math.random() - 0.5) * 2.2, -97.0);
    }
    pushMessage({ kind: "group_rx", fam: 0, net: "KS", tier: 0, ble: false, hops: 0, rssi: -48, snr10: 118, from: "2BE4", text: "T-Deck online on 917.250 MHz SF9 — Noise_IK + Mode A active." });
    pushMessage({ kind: "gw_rx", fam: 1, net: "LongFast", tier: 2, ble: true, hops: 1, rssi: -64, snr10: 75, from: "MT-W6J", text: "Checking in from Twin Peaks relay on Meshtastic LongFast." });
    pushMessage({ kind: "gw_rx", fam: 2, net: "bay-mesh", tier: 1, ble: true, hops: 1, rssi: -58, snr10: 92, from: "MC-KAI", text: "MeshCore room server synced — Ed25519 signature verified by gateway." });
    pushMessage({ kind: "dm_tx", fam: 0, net: "KS", tier: 0, ble: false, hops: 0, rssi: 0, ack: 2, from: "2BE4", text: "Confirmed SAS 418902 — pinning peer to KENC flash." });
    pushMessage({ kind: "gw_rx", fam: 3, net: "rns-0", tier: 1, ble: true, hops: 1, rssi: -61, snr10: 84, from: "RNS-9F", text: "Reticulum LXMF gateway heartbeat OK." });

    logConsole("Live Multi-Mesh Simulator started (Kestrel + Meshtastic + MeshCore + Reticulum)");
    let simStep = 0;
    simTimer = setInterval(() => {
      if (state.transport !== "sim") return;
      simStep += 1;
      const jitter = (Math.random() - 0.5) * 2.4;
      const inst = -96.5 + jitter;
      state.radio.wd_inst2 = Math.round(inst * 2);
      state.radio.wd_base2 = -194;
      const d = new Date();
      state.geotz.hh = d.getHours();
      state.geotz.mm = d.getMinutes();
      // Gentle simulated car-node movement for Map View v1 demo (in-memory only).
      state.geotz.lat_e5 += Math.round(6 * Math.cos(simStep * 0.18));
      state.geotz.lon_e5 += Math.round(7 * Math.sin(simStep * 0.14) + 5);
      recordBreadcrumb(state.geotz.lat_e5 / 1e5, state.geotz.lon_e5 / 1e5, state.gnss.hacc_mm / 1000);
      recordRssiPoint(inst, -97.0);
      renderHeader();
      if (state.activeView === "map") renderMap();
    }, 1400);
  });
}

function handleSimCommand(cmd) {
  const parts = cmd.trim().split(/\s+/);
  const c = parts[0];
  if (c === "group" || c === "group_bridge" || c === "ble_group") {
    const txt = cmd.slice(c.length).trim();
    state.radio.tx++;
    pushMessage({
      kind: c,
      fam: 0,
      net: "KS",
      tier: 0,
      ble: c === "ble_group",
      ack: 1,
      from: "SELF",
      text: txt,
      okToBridge: c === "group_bridge",
    });
  } else if (c === "dm" || c === "dm_bridge" || c === "ble_dm") {
    const peer = (parts[1] || "2BE4").slice(0, 4).toUpperCase();
    const txt = parts.slice(c === "ble_dm" ? 1 : 2).join(" ");
    state.radio.tx++;
    pushMessage({
      kind: c,
      fam: 0,
      net: "KS",
      tier: 0,
      ble: c === "ble_dm",
      ack: 1,
      from: peer,
      text: txt,
      okToBridge: c === "dm_bridge",
    });
    setTimeout(() => {
      const last = state.messages[state.messages.length - 1];
      if (last && last.ack === 1) {
        last.ack = 2;
        logConsole(`[KESTREL ACK_RX] from=${parts[1] || "2be498e8d701046d"} verified=true`);
        renderChat();
      }
    }, 550);
  } else if (c === "gw_bridge") {
    state.bridge.master = parts[1] === "on";
    renderAll();
  } else if (c === "bridge") {
    state.bridge.opaque = parts[1] === "on";
    renderAll();
  } else if (c === "gw_rule_add" && parts.length >= 10) {
    const rule = {
      id: Number(parts[1]),
      en: true,
      sf: Number(parts[2]),
      st: parts[3],
      df: Number(parts[4]),
      dt: parts[5],
      kinds: Number(parts[6]),
      tier: Number(parts[7]),
      hops: Number(parts[8]),
      rate: Number(parts[9]),
    };
    state.bridge.rules = state.bridge.rules.filter((r) => r.id !== rule.id).concat(rule).sort((a, b) => a.id - b.id);
    renderAll();
  } else if (c === "gw_rule_del") {
    const id = Number(parts[1]);
    state.bridge.rules = state.bridge.rules.filter((r) => r.id !== id);
    renderAll();
  } else if (c === "ble_gw" && parts.length >= 5) {
    const tag = parts[1];
    const tier = Number(parts[2]);
    const sender = parts[3];
    const text = parts.slice(4).join(" ");
    const fam = tag.toUpperCase().includes("MC") ? 2 : 1;
    state.bridge.allow++;
    pushMessage({ kind: "gw_rx", fam, net: tag, tier, ble: true, hops: 1, rssi: -55, from: sender, text });
    renderAll();
  } else if (c === "loc" && parts.length >= 3) {
    const lat = Number(parts[1]);
    const lon = Number(parts[2]);
    state.geotz.has_coords = true;
    state.geotz.lat_e5 = Math.round(lat * 100000);
    state.geotz.lon_e5 = Math.round(lon * 100000);
    const approxMin = Math.round(lon / 15) * 60;
    state.geotz.offset_min = approxMin;
    state.geotz.utc = formatUtcOffset(approxMin);
    renderAll();
  } else if (c === "role" && parts[1]) {
    state.node.role = parts[1];
    renderAll();
  } else if (c === "txpwr" && parts[1]) {
    const drv = Number(parts[1]);
    if (Number.isFinite(drv)) {
      state.radio.tx_dbm = drv;
      state.radio.tx_out_tenths = drv * 10 + (state.radio.pa_gain_tenths || 0);
    }
    renderAll();
  } else if (c === "pin" && parts[1]) {
    const p = state.peers.find((x) => x.id === parts[1]);
    if (p) p.pin = true;
    renderAll();
  } else if (c === "dm_init" && parts[1]) {
    const p = state.peers.find((x) => x.id === parts[1]);
    if (p) {
      p.dm = true;
      p.sas = Math.floor(100000 + Math.random() * 899999);
    }
    renderAll();
  } else if (c === "ble_bridge") {
    const arg = (parts[1] || "").trim();
    if (arg === "on" || arg === "1" || arg === "true") {
      state.ble.bridge_en = !state.ble.only;
    } else if (arg === "off" || arg === "0" || arg === "false") {
      state.ble.bridge_en = false;
    }
    logConsole(`[KESTREL BLE_BRIDGE] enabled=${state.ble.bridge_en} used_ms=${state.ble.bridge_used_ms} cap_ms=${state.ble.bridge_cap_ms}`);
    renderAll();
  } else if (c === "ble_uplink") {
    const arg = (parts[1] || "").trim();
    const arg2 = (parts[2] || "").trim();
    if (arg === "off" || arg === "0" || arg === "false") {
      state.ble.uplink_en = false;
      state.ble.uplink_up = false;
      state.ble.uplink_verified = false;
      state.ble.peers = state.ble.peers.filter((p) => p.slot !== 3);
    } else if (arg === "on" || arg === "1" || arg === "true" || /^[0-9a-fA-F]{16}$/.test(arg)) {
      const hexTarget = /^[0-9a-fA-F]{16}$/.test(arg) ? arg.toLowerCase() : (/^[0-9a-fA-F]{16}$/.test(arg2) ? arg2.toLowerCase() : state.ble.uplink_target);
      if (hexTarget && /^[0-9a-f]{16}$/.test(hexTarget) && !/^0+$/.test(hexTarget)) {
        state.ble.uplink_en = true;
        state.ble.uplink_up = true;
        state.ble.uplink_verified = true;
        state.ble.uplink_target = hexTarget;
        state.ble.peers = state.ble.peers.filter((p) => p.slot !== 3);
        state.ble.peers.push({ slot: 3, id: hexTarget, verified: true, roles: 7, gw_mask: 0, rssi: -44 });
      } else {
        logConsole(`[KESTREL ERR] ble_uplink requires a non-zero 16-hex NodeId target`);
      }
    }
    logConsole(`[KESTREL BLE_UPLINK] enabled=${state.ble.uplink_en} connected=${state.ble.uplink_up} verified=${state.ble.uplink_verified} target=${state.ble.uplink_target || "none"}`);
    renderAll();
  } else if (c === "region" && parts[1]) {
    const code = parts[1].toLowerCase();
    if (VALID_REGIONS.has(code)) {
      const profiles = {
        us915: { region: "US915", freq_hz: 917250000, sf: 9, bw_khz: 500, cr: 5, duty_pm: 1000 },
        eu868: { region: "EU868_G3", freq_hz: 869525000, sf: 9, bw_khz: 125, cr: 5, duty_pm: 100 },
        eu868_1: { region: "EU868_G1", freq_hz: 868100000, sf: 9, bw_khz: 125, cr: 5, duty_pm: 10 },
        au915: { region: "AU915", freq_hz: 916800000, sf: 9, bw_khz: 500, cr: 5, duty_pm: 1000 },
        bench: { region: "BENCH", freq_hz: 917250000, sf: 9, bw_khz: 250, cr: 5, duty_pm: 1000 },
      };
      state.radio = { ...state.radio, ...profiles[code], region_set: true, tx_ok: true };
      logConsole(`[KESTREL REGION] region=${state.radio.region} tx_ok=true`);
      renderAll();
    }
  } else if (c === "gnss") {
    const g = state.gnss;
    const tz = state.geotz;
    logConsole(
      `[KESTREL GNSS] ubx=${g.ubx} fix=${g.fix} fix_ok=${g.fix_ok} sv=${g.sv} hacc_mm=${g.hacc_mm} spoof=${g.spoof} jam=${g.jam} jam_ind=${g.jam_ind} rx_err=${g.rx_err} rx_ovf=${g.rx_ovf} has_coords=${tz.has_coords} lat_e5=${tz.lat_e5} lon_e5=${tz.lon_e5} tz_min=${tz.offset_min} baud=${g.baud} rx_ring_ovf=${g.rx_ring_ovf} alt_m=${g.alt_m} spd_cms=${g.spd_cms} hdg_d10=${g.hdg_d10}`,
    );
    renderMap();
  } else if (c === "theme" && parts[1]) {
    state.node.theme = parts[1];
    logConsole(`[KESTREL THEME] theme=${parts[1]} persisted=true`);
  }
}

async function disconnectAll() {
  if (serialPollTimer) { clearInterval(serialPollTimer); serialPollTimer = null; }
  if (simTimer) { clearInterval(simTimer); simTimer = null; }
  const reader = serialReader;
  serialReader = null;
  const writer = serialWriter;
  serialWriter = null;
  const port = serialPort;
  serialPort = null;
  const dev = bleDevice;
  bleDevice = null; bleTxChar = null; bleRxChar = null;
  resetGnssAndMapSession();
  setConnectionUi("none", "Disconnected");
  renderAll();
  if (reader) { try { await reader.cancel(); } catch {} }
  if (writer) { try { writer.releaseLock(); } catch {} }
  if (port) { try { await port.close(); } catch {} }
  if (dev && dev.gatt && dev.gatt.connected) { try { dev.gatt.disconnect(); } catch {} }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
function renderHeader() {
  const g = state.geotz;
  const hhmm = g.hh >= 0 ? `${String(g.hh).padStart(2, "0")}:${String(g.mm).padStart(2, "0")}` : "--:--";
  $("clockChip").textContent = `Geo-TZ: ${hhmm} UTC${g.utc}${g.dst ? " DST" : ""}`;
  const rfChipEl = $("rfChip");
  const isBleOnly = state.ble.only || state.radio.silicon === "BLE5.0" || state.node.board === "t-dongle-s3" || state.node.board === "nrf52840-dongle";
  if (isBleOnly) {
    rfChipEl.textContent = state.ble.hub
      ? `BLE HUB (No LoRa) · ${state.ble.peers.length}/${state.ble.slots_max || 4} slots${state.ble.uplink_verified ? ` · ⇄ ${state.ble.uplink_target.slice(0, 8)}✓` : ""}`
      : `BLE-Only (No LoRa) · KS-BLE-1`;
  } else if (state.radio.freq_hz > 0) {
    const regTag = state.radio.region && state.radio.region !== "—" ? `${state.radio.region} · ` : "";
    rfChipEl.textContent = `${regTag}${(state.radio.freq_hz / 1e6).toFixed(3)} MHz · SF${state.radio.sf} · BW${state.radio.bw_khz}`;
  } else {
    rfChipEl.textContent = state.radio.region && state.radio.region !== "—" ? state.radio.region : "RF: —";
  }

  $("miniBoard").textContent = state.node.board;
  const miniBuild = $("miniBuild");
  if (miniBuild) {
    miniBuild.textContent = state.node.build
      ? `${state.node.build}${state.node.flavour ? ` (${state.node.flavour})` : ""}`
      : "—";
  }
  $("miniId").textContent = state.node.node_id.length > 10 ? state.node.node_id.slice(0, 12) + "…" : state.node.node_id;
  $("miniRole").textContent = state.node.role;
  $("miniKenc").textContent = state.node.kenc ? "FLASH OK" : "RAM";
  $("miniTxRx").textContent = isBleOnly ? `BLE ${state.ble.tx} / ${state.ble.rx}` : `${state.radio.tx} / ${state.radio.rx}`;
  $("miniBle").textContent = state.ble.hub
    ? `HUB ${state.ble.peers.length}/${state.ble.slots_max || 4}${state.ble.uplink_up ? "+UL" : ""}`
    : (state.ble.connected ? `UP (${state.ble.tx}/${state.ble.rx})` : "SCAN");

  $("badgeChat").textContent = String(state.messages.length);
  $("badgePeers").textContent = String(state.peers.length);
  $("badgeRules").textContent = String(state.bridge.rules.length);
  $("badgeEpoch").textContent = `E${state.node.epoch}`;
  const wdTot = state.radio.wd_floor + state.radio.wd_pre;
  $("badgeWd").textContent = wdTot === 0 ? "OK" : `RST:${wdTot}`;
}

function renderChat() {
  const list = $("msgList");
  const q = state.chatSearch.trim().toLowerCase();
  const filtered = state.messages.filter((m) => {
    const fm = familyMeta(m.fam, m.net);
    if (state.chatFilter === "kestrel" && fm.key !== "kestrel") return false;
    if (state.chatFilter === "meshtastic" && fm.key !== "meshtastic") return false;
    if (state.chatFilter === "meshcore" && fm.key !== "meshcore") return false;
    if (state.chatFilter === "reticulum" && fm.key !== "reticulum") return false;
    if (state.chatFilter === "rf" && m.ble) return false;
    if (state.chatFilter === "ble" && !m.ble) return false;
    if (q && !m.text.toLowerCase().includes(q) && !m.from.toLowerCase().includes(q) && !m.net.toLowerCase().includes(q)) return false;
    return true;
  });

  if (filtered.length === 0) {
    setChildren(
      list,
      el(
        "div",
        { className: "card", style: "text-align:center;color:var(--text-dim);padding:34px;" },
        "No messages match this filter yet. Connect a Kestrel device over ",
        el("strong", null, "USB Serial"),
        " or ",
        el("strong", null, "BLE Piconet"),
        ", or click ",
        el("strong", null, "Live Demo"),
        " to explore."
      )
    );
  } else {
    const cards = filtered.map((m) => {
      const fm = familyMeta(m.fam, m.net);
      const tm = trustMeta(m.tier);
      const trPill = el("span", { className: m.ble ? "pill tr-ble" : "pill tr-rf" }, m.ble ? "BLE Piconet" : "LoRa RF");
      const ackBadge =
        m.ack === 2
          ? el("span", { style: "color:var(--ok);font-weight:700;" }, "✓✓ ACK")
          : m.ack === 1
          ? el("span", { style: "color:var(--text-dim);" }, "✓ Sent")
          : null;
      const hopsVal = finiteNum(m.hops, 0);
      const rssiVal = finiteNum(m.rssi, 0);
      const linkInfo = rssiVal ? `${hopsVal}H · ${rssiVal} dBm` : `${hopsVal}H`;
      const sel = state.selectedMsgId === m.id ? " selected" : "";
      const netLabel = `${tm.marker} ${fm.name}${m.net && m.net !== fm.short ? ` · ${m.net}` : ""}`;
      return el(
        "div",
        { className: `msg-card ${fm.css}${sel}`, "data-msgid": String(m.id) },
        el(
          "div",
          { className: "msg-meta" },
          el(
            "div",
            { className: "msg-badges" },
            el("span", { className: `pill ${fm.css}` }, netLabel),
            el("span", { className: `pill ${tm.css}` }, tm.code),
            trPill,
            el("span", { className: "mono", style: "font-size:12px;font-weight:700;" }, m.from),
            m.okToBridge ? el("span", { className: "pill net-rns" }, "ok_to_bridge") : null
          ),
          el("div", { className: "msg-right mono" }, el("span", null, linkInfo), ackBadge, el("span", null, m.time))
        ),
        el("div", { className: "msg-body" }, m.text)
      );
    });
    setChildren(list, cards);
    list.scrollTop = list.scrollHeight;
  }

  // Populate DM target dropdown
  const sel = $("dmTargetSelect");
  const prev = sel.value;
  const opts = [
    el("option", { value: "" }, "Select peer for DM…"),
    ...state.peers.map((p) => {
      const sasStr = String(finiteNum(p.sas, 0)).padStart(6, "0");
      const label = `${p.id.slice(0, 8)} ${p.dm ? `(SAS ${sasStr})` : "(unpaired)"}${p.ble ? " [BLE]" : ""}`;
      return el("option", { value: p.id }, label);
    }),
  ];
  setChildren(sel, opts);
  if (prev) sel.value = prev;

  renderInspector();
}

function renderInspector() {
  const box = $("inspectorBody");
  const m = state.messages.find((x) => x.id === state.selectedMsgId);
  if (!m) {
    setChildren(
      box,
      el(
        "p",
        null,
        "Select any message in the feed to inspect its origin mesh family, non-downgrade RFC-0006 trust tier, transport, hop count, RSSI/SNR, and delivery receipt."
      )
    );
    return;
  }
  const fm = familyMeta(m.fam, m.net);
  const tm = trustMeta(m.tier);
  const rssiVal = finiteNum(m.rssi, 0);
  const snrVal = (finiteNum(m.snr10, 0) / 10).toFixed(1);
  const kvRow = (label, value) => [
    el("span", { style: "color:var(--text-faint);" }, label),
    el("strong", null, value),
  ];
  setChildren(
    box,
    el(
      "div",
      { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;" },
      el("span", { className: `pill ${fm.css}` }, fm.name),
      el("span", { className: `pill ${tm.css}` }, `${tm.code} · ${tm.label}`)
    ),
    el("p", { style: "font-size:12px;color:var(--text-dim);margin:0 0 10px;" }, tm.desc),
    el(
      "div",
      { className: "mono", style: "display:grid;grid-template-columns:auto 1fr;gap:5px 10px;font-size:12px;" },
      kvRow("src_net_family", `${finiteNum(m.fam, 0)} (${fm.key})`),
      kvRow("src_net_tag", m.net),
      kvRow("trust_tier", `${finiteNum(m.tier, 3)} (${tm.code})`),
      kvRow("transport", m.ble ? "BLE 5.0 Piconet (KS-BLE-1)" : "LoRa Sub-GHz RF (0x56)"),
      kvRow("sender", m.from),
      kvRow("hops", String(finiteNum(m.hops, 0))),
      kvRow("rssi / snr", rssiVal ? `${rssiVal} dBm / ${snrVal} dB` : "local TX"),
      kvRow("ack_receipt", m.ack === 2 ? "Verified ✓✓" : m.ack === 1 ? "Sent ✓" : "Inbound RX"),
      kvRow("ok_to_bridge", m.okToBridge ? "true (consented)" : "false (native only)")
    )
  );
}

function renderTopology() {
  const svg = $("topoSvg");
  const styles = typeof getComputedStyle === "function" ? getComputedStyle(document.documentElement) : null;
  const cssVar = (name, fallback) => (styles ? styles.getPropertyValue(name).trim() || fallback : fallback);
  const cKs = cssVar("--ks", "#c8622e");
  const cOk = cssVar("--ok", "#22c55e");
  const cBle = cssVar("--ble", "#38bdf8");
  const cWarn = cssVar("--warn", "#f59e0b");
  const cText = cssVar("--text", "#e5e7eb");
  const cDim = cssVar("--text-dim", "#9ca3af");
  const cSurf = cssVar("--surface-2", "#18181b");
  const cBorder = cssVar("--border-strong", "#3f3f46");

  const cx = 340, cy = 220, r = 148;
  const svgNodes = [
    svgEl(
      "defs",
      null,
      svgEl(
        "filter",
        { id: "glow" },
        svgEl("feGaussianBlur", { stdDeviation: "3", result: "b" }),
        svgEl("feMerge", null, svgEl("feMergeNode", { in: "b" }), svgEl("feMergeNode", { in: "SourceGraphic" }))
      )
    ),
    svgEl("circle", { cx, cy, r: 85, fill: "none", stroke: cBorder, "stroke-opacity": "0.35", "stroke-dasharray": "3 5" }),
    svgEl("circle", { cx, cy, r: 165, fill: "none", stroke: cBorder, "stroke-opacity": "0.25", "stroke-dasharray": "3 5" }),
  ];

  const peers = state.peers;
  peers.forEach((p, idx) => {
    const angle = (idx / Math.max(peers.length, 1)) * Math.PI * 2 - Math.PI / 2;
    const px = cx + Math.cos(angle) * r;
    const py = cy + Math.sin(angle) * r;
    const isBle = Boolean(p.ble);
    const stroke = isBle ? cBle : p.dm ? cOk : cWarn;
    const lineAttrs = { x1: cx, y1: cy, x2: px, y2: py, stroke, "stroke-width": "2.5" };
    if (isBle) lineAttrs["stroke-dasharray"] = "7 5";
    svgNodes.push(svgEl("line", lineAttrs));

    const mx = (cx + px) / 2, my = (cy + py) / 2;
    svgNodes.push(svgEl("rect", { x: mx - 26, y: my - 10, width: 52, height: 18, rx: 9, fill: cSurf, stroke, "stroke-width": "1" }));
    svgNodes.push(
      svgEl(
        "text",
        { x: mx, y: my + 3, "text-anchor": "middle", fill: stroke, "font-size": "10", "font-weight": "700", class: "mono" },
        isBle ? "BLE" : p.nh ? "RELAY" : "LoRa"
      )
    );

    const shortId = p.id.slice(0, 4).toUpperCase();
    const sasStr = String(finiteNum(p.sas, 0)).padStart(6, "0");
    const epStr = String(finiteNum(p.ep, 0));
    const nodeGroup = svgEl(
      "g",
      { class: "topo-node", "data-peerid": p.id, style: "cursor:pointer;" },
      state.selectedPeerId === p.id
        ? svgEl("circle", { cx: px, cy: py, r: 33, fill: "none", stroke: cKs, "stroke-width": "2.5" })
        : null,
      svgEl("circle", { cx: px, cy: py, r: 26, fill: cSurf, stroke, "stroke-width": "2.5" }),
      svgEl("text", { x: px, y: py + 4, "text-anchor": "middle", fill: cText, "font-size": "11", "font-weight": "700", class: "mono" }, shortId),
      svgEl(
        "text",
        { x: px, y: py + 42, "text-anchor": "middle", fill: cDim, "font-size": "10.5", class: "mono" },
        `${p.dm ? `SAS ${sasStr}` : `EP ${epStr}`}${p.pin ? " ★" : ""}`
      )
    );
    nodeGroup.addEventListener("click", () => {
      state.selectedPeerId = p.id;
      renderTopology();
    });
    svgNodes.push(nodeGroup);
  });

  // Center Local Node
  svgNodes.push(
    svgEl(
      "g",
      null,
      svgEl("circle", { cx, cy, r: 36, fill: cSurf, stroke: cKs, "stroke-width": "3", filter: "url(#glow)" }),
      svgEl("text", { x: cx, y: cy + 4, "text-anchor": "middle", fill: cKs, "font-size": "12", "font-weight": "800", class: "mono" }, "LOCAL"),
      svgEl("text", { x: cx, y: cy + 52, "text-anchor": "middle", fill: cText, "font-size": "11", "font-weight": "600", class: "mono" }, state.node.board)
    )
  );

  setChildren(svg, svgNodes);

  // BLE 5.0 Piconet Hub & Cross-Link Slots Panel (only shown on BLE hub boards)
  const hubCard = $("piconetHubCard");
  if (hubCard) {
    hubCard.style.display = state.ble.hub ? "" : "none";
  }
  const slotsGrid = $("piconetSlotsGrid");
  if (slotsGrid && state.ble.hub) {
    const targetInput = $("uplinkTargetInput");
    if (targetInput && document.activeElement !== targetInput && state.ble.uplink_target) {
      targetInput.value = state.ble.uplink_target;
    }
    const shortTarget = state.ble.uplink_target ? state.ble.uplink_target.slice(0, 8) + "…" : "16-hex ID";
    const ulBtn = $("btnToggleBleUplink");
    if (ulBtn) {
      const bleReadOnly = state.transport === "ble";
      ulBtn.disabled = bleReadOnly;
      ulBtn.textContent = bleReadOnly
        ? "Use USB kestrel-cli ble-uplink"
        : state.ble.uplink_en
        ? (state.ble.uplink_verified
            ? `Cross-Link VERIFIED ✓ → ${shortTarget} (Disable)`
            : state.ble.uplink_up
              ? `Cross-Link AUTHING ${shortTarget}… (Disable)`
              : `Cross-Link SCANNING ${shortTarget}… (Disable)`)
        : `Cross-Link Slot 3: OFF`;
      ulBtn.className = state.ble.uplink_verified ? "btn sm primary" : "btn sm ble";
    }
    const summary = $("hubSummaryText");
    if (summary) {
      const nConn = state.ble.peers.length;
      const nVer = finiteNum(state.ble.verified, 0);
      const modeLbl = `4-slot BLE 5.0 Peripheral Hub (${nConn}/4 connected, ${nVer} Ed25519 verified)`;
      const ulLbl = state.ble.uplink_verified
        ? ` · Slot 3 verified uplink → ${state.ble.uplink_target}`
        : state.ble.uplink_en
          ? ` · Slot 3 seeking verified ${state.ble.uplink_target || "target"}…`
          : ` · Slot 3 uplink OFF (persisted default)`;
      summary.textContent = modeLbl + ulLbl;
    }
    const bySlot = new Map();
    for (const bp of state.ble.peers) {
      if (bp && Number.isFinite(Number(bp.slot))) bySlot.set(Number(bp.slot), bp);
    }
    const maxSlots = Math.max(1, Math.min(4, finiteNum(state.ble.slots_max, 4)));
    const slotCards = [];
    for (let s = 0; s < maxSlots; s++) {
      const bp = bySlot.get(s);
      const isUplinkSlot = s === 3 && state.ble.uplink_en;
      const roleLabel = isUplinkSlot ? `UPLINK → ${shortTarget}` : "PERIPHERAL SLOT";
      const connected = Boolean(bp);
      const verified = Boolean(bp && bp.verified);
      const peerId =
        connected && bp.id && bp.id !== "0000000000000000"
          ? `${String(bp.id).slice(0, 12)}…`
          : connected
          ? "CONNECTED (awaiting BleLinkAuth)"
          : isUplinkSlot
          ? "SCANNING…"
          : "ADVERTISING";
      const rssiTxt = connected && Number.isFinite(Number(bp.rssi)) ? `${bp.rssi} dBm` : "—";
      const badgeCls = connected ? (verified ? "pill tier-0" : "pill tier-2") : "pill net-ext";
      const badgeTxt = connected ? (verified ? "VERIFIED ✓" : "UNVERIFIED") : isUplinkSlot ? "SCAN" : "OPEN";
      const borderCol = connected ? (verified ? "var(--ok)" : "var(--ble)") : "var(--border)";
      slotCards.push(
        el(
          "div",
          { style: `padding:10px 12px;border-radius:10px;background:var(--bg);border:1px solid ${borderCol};` },
          el(
            "div",
            { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;" },
            el("span", { className: "mono", style: "font-size:11px;font-weight:700;color:var(--text-dim);" }, `SLOT ${s}`),
            el("span", { className: badgeCls }, badgeTxt)
          ),
          el("div", { style: "font-size:11px;color:var(--ble);font-weight:600;margin-bottom:3px;" }, roleLabel),
          el("div", { className: "mono", style: "font-size:12px;font-weight:700;color:var(--text);" }, peerId),
          el("div", { className: "mono", style: "font-size:11px;color:var(--text-dim);margin-top:2px;" }, `RSSI: ${rssiTxt}`)
        )
      );
    }
    setChildren(slotsGrid, slotCards);
  }

  // Opt-In BLE -> LoRa Bridge Card (shown on LoRa-equipped nodes)
  const bridgeCard = $("bleLoraBridgeCard");
  if (bridgeCard) {
    const isBleOnly = state.ble.only || state.radio.silicon === "BLE5.0" || state.node.board === "t-dongle-s3" || state.node.board === "nrf52840-dongle";
    bridgeCard.style.display = isBleOnly ? "none" : "";
    if (!isBleOnly) {
      const usedS = (finiteNum(state.ble.bridge_used_ms, 0) / 1000).toFixed(1);
      const capMs = finiteNum(state.ble.bridge_cap_ms, 0);
      const capS = (capMs / 1000).toFixed(1);
      const budgetEl = $("bleBridgeBudgetText");
      if (budgetEl) {
        const regLbl = state.radio.region ? ` (${state.radio.region})` : "";
        budgetEl.textContent = `Sub-budget${regLbl}: ${usedS} / ${capS} s/hr (20% cap)`;
      }
      const brBtn = $("btnToggleBleLoraBridge");
      if (brBtn) {
        const bleReadOnly = state.transport === "ble";
        brBtn.disabled = bleReadOnly;
        brBtn.textContent = bleReadOnly
          ? "Use USB kestrel-cli ble-bridge"
          : state.ble.bridge_en
            ? "BLE → LoRa Bridge: ON (Click to Disable)"
            : "BLE → LoRa Bridge: OFF (Click to Enable)";
        brBtn.className = state.ble.bridge_en ? "btn sm primary" : "btn sm";
      }
    }
  }

  // Peer Table
  const tbody = $("peerTableBody");
  if (peers.length === 0) {
    setChildren(
      tbody,
      el(
        "tr",
        null,
        el(
          "td",
          { colspan: "7", style: "color:var(--text-dim);text-align:center;padding:18px;" },
          "No verified peers in KeyStore yet. Send a Beacon to discover peers."
        )
      )
    );
  } else {
    const rows = peers.map((p) => {
      const epStr = String(finiteNum(p.ep, 0));
      const nhVal = finiteNum(p.nh, 0);
      const sasStr = String(finiteNum(p.sas, 0)).padStart(6, "0");
      return el(
        "tr",
        null,
        el("td", { className: "mono" }, el("strong", null, p.id)),
        el("td", null, el("span", { className: p.ble ? "pill tr-ble" : "pill tr-rf" }, p.ble ? "BLE Piconet" : "LoRa RF")),
        el("td", { className: "mono" }, epStr),
        el("td", { className: "mono" }, nhVal ? `0x${nhVal.toString(16).padStart(4, "0")}` : "Direct"),
        el("td", { className: "mono" }, p.dm ? el("span", { className: "pill tier-0" }, sasStr) : "—"),
        el("td", null, p.pin ? el("span", { className: "pill net-mt" }, "Pinned") : "Observed"),
        el(
          "td",
          { style: "display:flex;gap:5px;" },
          el("button", { className: "btn sm", "data-act": "pair", "data-id": p.id }, "Pair"),
          el("button", { className: "btn sm", "data-act": "pin", "data-id": p.id }, "Pin"),
          el("button", { className: "btn sm", "data-act": "inspect-peer", "data-id": p.id }, "Inspect")
        )
      );
    });
    setChildren(tbody, rows);
  }

  // Peer Detail Card
  const detail = $("peerDetailBody");
  const sp = peers.find((x) => x.id === state.selectedPeerId);
  if (!sp) {
    setChildren(
      detail,
      el("p", null, "Click any peer in the topology graph or table to inspect its Noise_IK SAS code, NextHop route, and BLE piconet status.")
    );
  } else {
    const spSasStr = String(finiteNum(sp.sas, 0)).padStart(6, "0");
    const btnPair = el("button", { className: "btn primary sm", id: "btnDetailPair" }, "Initiate Noise_IK");
    const btnPin = el("button", { className: "btn sm", id: "btnDetailPin" }, "Pin Peer (KENC)");
    const btnDm = el("button", { className: "btn sm", id: "btnDetailDm" }, "Open DM in Chat");
    btnPair.onclick = () => sendCommand(sp.ble ? `ble_pair ${sp.id}` : `dm_init ${sp.id}`);
    btnPin.onclick = () => sendCommand(`pin ${sp.id}`);
    btnDm.onclick = () => {
      switchView("chat");
      $("sendMode").value = sp.ble ? "ble_dm" : "dm";
      $("dmTargetSelect").value = sp.id;
      $("sendMode").dispatchEvent(new Event("change"));
      $("chatInput").focus();
    };
    setChildren(
      detail,
      el("div", { className: "mono", style: "font-size:15px;font-weight:700;margin-bottom:8px;" }, sp.id),
      el(
        "div",
        { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;" },
        el("span", { className: sp.ble ? "pill tr-ble" : "pill tr-rf" }, sp.ble ? "BLE 5.0 Piconet" : "LoRa RF"),
        el("span", { className: sp.pin ? "pill net-mt" : "pill net-ext" }, sp.pin ? "Pinned KeyStore" : "Observed Partition")
      ),
      el(
        "div",
        { style: "padding:12px;border-radius:10px;background:var(--bg);border:1px solid var(--border);margin-bottom:12px;text-align:center;" },
        el("div", { style: "font-size:11px;color:var(--text-dim);text-transform:uppercase;" }, "6-Digit Noise_IK SAS"),
        el("div", { className: "mono", style: "font-size:26px;font-weight:800;color:var(--ok);letter-spacing:0.12em;" }, sp.dm ? spSasStr : "UNPAIRED")
      ),
      el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, btnPair, btnPin, btnDm)
    );
  }
}

function renderBridge() {
  const b = state.bridge;
  $("statGwMaster").textContent = b.master ? "ACTIVE" : "FAIL-CLOSED";
  $("statGwMaster").style.color = b.master ? "var(--ok)" : "var(--warn)";
  $("btnToggleGwMaster").textContent = b.master ? "Master: ACTIVE (Click to Disable)" : "Master: FAIL-CLOSED (Click to Enable)";
  $("btnToggleOpaque").textContent = `Opaque Uplink: ${b.opaque ? "ON" : "OFF"}`;
  $("statGwRules").textContent = `${b.rules.length} / 8`;
  $("statGwAllow").textContent = String(b.allow);
  $("statGwDrop").textContent = String(b.drop);

  const tbody = $("rulesTableBody");
  if (b.rules.length === 0) {
    setChildren(
      tbody,
      el(
        "tr",
        null,
        el(
          "td",
          { colspan: "7", style: "color:var(--text-dim);text-align:center;padding:18px;" },
          "No bridge rules installed (fail-closed default). Create one above."
        )
      )
    );
  } else {
    const rows = b.rules.map((r) => {
      const sf = familyMeta(r.sf, r.st);
      const df = familyMeta(r.df, r.dt);
      const kinds = [r.kinds & 1 ? "Text" : "", r.kinds & 2 ? "Pos" : "", r.kinds & 4 ? "Telem" : ""].filter(Boolean).join(", ");
      const idStr = String(finiteNum(r.id, 0));
      const tierNum = Math.min(3, Math.max(0, finiteNum(r.tier, 3)));
      const hopsStr = String(finiteNum(r.hops, 1));
      const rateStr = String(finiteNum(r.rate, 1));
      return el(
        "tr",
        null,
        el("td", { className: "mono" }, `#${idStr}`),
        el(
          "td",
          null,
          el("span", { className: `pill ${sf.css}` }, `${sf.short}:${r.st}`),
          " → ",
          el("span", { className: `pill ${df.css}` }, `${df.short}:${r.dt}`)
        ),
        el("td", null, kinds || "—"),
        el("td", null, el("span", { className: `pill tier-${tierNum}` }, `≤ T${tierNum}`)),
        el("td", { className: "mono" }, hopsStr),
        el("td", { className: "mono" }, `${rateStr}/min`),
        el("td", null, el("button", { className: "btn sm danger", "data-delrule": idStr }, "Delete"))
      );
    });
    setChildren(tbody, rows);
  }
}

function renderRadio() {
  const r = state.radio;
  const g = state.geotz;
  $("wdBase").textContent = r.wd_base2 ? `${(r.wd_base2 / 2).toFixed(1)} dBm` : "-- dBm";
  $("wdFloor").textContent = String(r.wd_floor);
  $("wdPre").textContent = String(r.wd_pre);
  $("wdDeaf").textContent = `${r.wd_deaf_ms} ms`;
  $("wdCrc").textContent = String(r.crc_err);

  const isBleOnly = state.ble.only || r.silicon === "BLE5.0" || state.node.board === "t-dongle-s3" || state.node.board === "nrf52840-dongle";
  $("rfFreq").textContent = isBleOnly ? "2.4 GHz BLE 5.0" : (r.freq_hz > 0 ? `${(r.freq_hz / 1e6).toFixed(3)} MHz` : "—");
  $("rfModem").textContent = isBleOnly ? "KS-BLE-1 · 4-Slot Hub" : (r.sf > 0 ? `SF${r.sf} / BW${r.bw_khz} / CR4/${r.cr}` : "—");
  $("rfSync").textContent = isBleOnly ? "GATT UUID 61006c13…" : (r.sync && r.sync !== "—" ? `${r.sync} (0x56)` : "—");
  const rfRegEl = $("rfRegion");
  if (rfRegEl) {
    if (isBleOnly) {
      rfRegEl.textContent = "BLE-ONLY (No LoRa)";
    } else {
      const txLbl = r.region === "RX-ONLY" || (!r.tx_ok && r.region !== "—") ? " (TX OFF)" : r.tx_ok ? " (TX OK)" : "";
      rfRegEl.textContent = `${r.region || "—"}${txLbl}`;
    }
  }
  $("rfSilicon").textContent = r.silicon || "SX1262";
  $("rfLastLink").textContent = isBleOnly
    ? `${state.ble.peers.length}/${state.ble.slots_max || 4} BLE slots${state.ble.uplink_up ? ` · UL→${state.ble.uplink_target}` : ""}`
    : (r.rssi ? `${r.rssi} dBm / ${(r.snr10 / 10).toFixed(1)} dB` : "—");
  $("txPwrSlider").disabled = isBleOnly;
  $("txPwrSlider").max = String(r.tx_max_drive_dbm ?? 14);
  const regSel = $("regionSelect");
  const regBtn = $("btnApplyRegion");
  if (regSel && regBtn) {
    const bleReadOnly = state.transport === "ble";
    regSel.disabled = isBleOnly || bleReadOnly;
    regBtn.disabled = isBleOnly || bleReadOnly;
    const regMap = { US915: "us915", EU868_G3: "eu868", EU868_G1: "eu868_1", AU915: "au915", BENCH: "bench" };
    if (regMap[r.region] && document.activeElement !== regSel) {
      regSel.value = regMap[r.region];
    }
  }
  if (isBleOnly) {
    $("txPwrLabel").textContent = "BLE-Only Hub (No LoRa PA)";
  } else if (r.tx_dbm === null || r.tx_dbm === undefined) {
    $("txPwrLabel").textContent = "-- dBm";
  } else {
    $("txPwrSlider").value = String(r.tx_dbm);
    const pa = r.pa_gain_tenths || 0;
    const outT = r.tx_out_tenths !== null && r.tx_out_tenths !== undefined ? r.tx_out_tenths : r.tx_dbm * 10 + pa;
    if (pa > 0) {
      $("txPwrLabel").textContent = `${outT >= 0 ? "+" : ""}${(outT / 10).toFixed(1)} dBm out (drive ${r.tx_dbm >= 0 ? "+" : ""}${r.tx_dbm} dBm)`;
    } else {
      $("txPwrLabel").textContent = `${r.tx_dbm >= 0 ? "+" : ""}${r.tx_dbm} dBm`;
    }
  }

  $("geoClock").textContent = g.hh >= 0 ? `${String(g.hh).padStart(2, "0")}:${String(g.mm).padStart(2, "0")}` : "--:--";
  $("geoOffset").textContent = `UTC${g.utc}${g.dst ? " (DST)" : " (STD)"}${g.manual ? " MAN" : ""}`;
  if (g.has_coords) {
    $("geoLat").value = (g.lat_e5 / 100000).toFixed(4);
    $("geoLon").value = (g.lon_e5 / 100000).toFixed(4);
  }
  renderSparkline();
}

function renderSparkline() {
  const canvas = $("rssiCanvas");
  if (!canvas || typeof canvas.getContext !== "function") return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const w = canvas.width, h = canvas.height;
  const styles = getComputedStyle(document.documentElement);
  const bg = styles.getPropertyValue("--bg").trim();
  const grid = styles.getPropertyValue("--border").trim();
  const cKs = styles.getPropertyValue("--ks").trim();
  const cOk = styles.getPropertyValue("--ok").trim();
  const cErr = styles.getPropertyValue("--err").trim();
  const cDim = styles.getPropertyValue("--text-dim").trim();

  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  // Horizontal dBm grid lines (-120 to -60 dBm)
  const minDb = -120, maxDb = -60;
  const yFor = (db) => h - ((Math.max(minDb, Math.min(maxDb, db)) - minDb) / (maxDb - minDb)) * (h - 24) - 12;
  ctx.strokeStyle = grid;
  ctx.lineWidth = 1;
  ctx.font = "11px monospace";
  ctx.fillStyle = cDim;
  for (const db of [-110, -100, -90, -80, -70]) {
    const y = yFor(db);
    ctx.beginPath(); ctx.moveTo(46, y); ctx.lineTo(w - 10, y); ctx.stroke();
    ctx.fillText(`${db}`, 8, y + 4);
  }

  const hist = state.rssiHistory;
  if (hist.length < 2) {
    ctx.fillStyle = cDim;
    ctx.fillText("Waiting for SX1262 RX watchdog telemetry samples…", 60, h / 2);
    return;
  }

  const last = hist[hist.length - 1];
  $("sparkLegend").textContent = `INST: ${last.inst.toFixed(1)} dBm · BASE: ${last.base.toFixed(1)} dBm · +8 dB trigger: ${(last.base + 8).toFixed(1)} dBm`;

  // +8 dB deafness threshold dashed line
  const trigY = yFor(last.base + 8);
  ctx.save();
  ctx.setLineDash([6, 4]);
  ctx.strokeStyle = cErr;
  ctx.beginPath(); ctx.moveTo(46, trigY); ctx.lineTo(w - 10, trigY); ctx.stroke();
  ctx.restore();

  // Baseline line
  ctx.strokeStyle = cOk;
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  hist.forEach((pt, i) => {
    const x = 46 + (i / (hist.length - 1)) * (w - 58);
    const y = yFor(pt.base);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();

  // Instantaneous RSSI line
  ctx.strokeStyle = cKs;
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  hist.forEach((pt, i) => {
    const x = 46 + (i / (hist.length - 1)) * (w - 58);
    const y = yFor(pt.inst);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

function gnssBadgeClass(kind, val) {
  if (val === "ok") return "gnss-badge gnss-ok";
  if (val === "warn") return "gnss-badge gnss-warn";
  if ((kind === "spoof" && val === "alert") || (kind === "jam" && val === "crit")) {
    return "gnss-badge gnss-alert";
  }
  return "gnss-badge gnss-unk";
}

function fixTypeLabel(fix) {
  switch (fix) {
    case 3: return "3D Fix";
    case 4: return "GNSS + DR";
    case 2: return "2D (Gated)";
    case 1: return "DR Only";
    case 5: return "Time Only";
    default: return "No Fix";
  }
}

function renderMap() {
  const g = state.gnss;
  const tz = state.geotz;
  const badge = $("badgeGnss");
  if (badge) {
    if (g.spoof === "warn" || g.spoof === "alert") badge.textContent = "!SPF";
    else if (g.jam === "warn" || g.jam === "crit") badge.textContent = "!JAM";
    else if (g.fix_ok && (g.fix === 3 || g.fix === 4) && g.sv > 0) badge.textContent = `3D:${g.sv}`;
    else if (tz.has_coords) badge.textContent = "FIX";
    else badge.textContent = "NO FIX";
  }

  const mapFix = $("mapFix");
  if (mapFix) mapFix.textContent = g.fix_ok ? fixTypeLabel(g.fix) : (g.fix >= 3 ? `${fixTypeLabel(g.fix)} (Gated)` : fixTypeLabel(g.fix));
  const mapSv = $("mapSv");
  if (mapSv) mapSv.textContent = String(g.sv);
  const mapHacc = $("mapHacc");
  if (mapHacc) mapHacc.textContent = g.hacc_mm > 0 ? `${(g.hacc_mm / 1000).toFixed(2)} m` : "—";
  const mapUbx = $("mapUbx");
  if (mapUbx) {
    const baudTag = g.baud > 0 ? ` @ ${g.baud}` : "";
    mapUbx.textContent = g.ubx
      ? `ACTIVE${baudTag} (err:${g.rx_err} ovf:${g.rx_ovf} ring:${g.rx_ring_ovf})`
      : "OFF";
  }

  const mapSpoof = $("mapSpoof");
  if (mapSpoof) {
    mapSpoof.className = gnssBadgeClass("spoof", g.spoof);
    mapSpoof.textContent = g.spoof.toUpperCase();
  }
  const mapJam = $("mapJam");
  if (mapJam) {
    mapJam.className = gnssBadgeClass("jam", g.jam);
    mapJam.textContent = g.jam === "unk" ? "UNK" : `${g.jam.toUpperCase()} (${g.jam_ind})`;
  }
  const mapLat = $("mapLat");
  if (mapLat) mapLat.textContent = tz.has_coords ? (tz.lat_e5 / 1e5).toFixed(5) : "—";
  const mapLon = $("mapLon");
  if (mapLon) mapLon.textContent = tz.has_coords ? (tz.lon_e5 / 1e5).toFixed(5) : "—";
  const mapAlt = $("mapAlt");
  if (mapAlt) mapAlt.textContent = g.fix_ok ? `${g.alt_m} m` : "—";
  const mapSpeed = $("mapSpeed");
  if (mapSpeed) mapSpeed.textContent = g.fix_ok ? `${(g.spd_cms * 0.036).toFixed(1)} km/h` : "—";
  const mapHeading = $("mapHeading");
  if (mapHeading) mapHeading.textContent = g.fix_ok && g.hdg_d10 >= 0 ? `${(g.hdg_d10 / 10).toFixed(1)}°` : "—";
  const mapTrailCount = $("mapTrailCount");
  if (mapTrailCount) mapTrailCount.textContent = `${state.map.breadcrumbs.length} (RAM only)`;

  // Render typed shared peer positions pane (empty until RFC-0002 §4.2 lands; NO consent toggles).
  const peerListEl = $("mapPeerList");
  if (peerListEl) {
    const peers = state.map.peerPositions;
    if (!peers.length) {
      peerListEl.replaceChildren(
        el(
          "div",
          null,
          "No shared peer positions. Peer location sharing is disabled until RFC-0002 §4.2 (encrypted DmData/GroupData with local opt-in consent) ships.",
        ),
      );
    } else {
      const items = peers.map((p) =>
        el(
          "div",
          { className: "kv mono", style: "margin-bottom:4px;" },
          el("span", null, String(p.label || p.id || "peer")),
          el("strong", null, `${Number(p.lat).toFixed(4)}, ${Number(p.lon).toFixed(4)}`),
        ),
      );
      peerListEl.replaceChildren(...items);
    }
  }

  const svg = $("mapSvg");
  if (!svg) return;
  const W = 760;
  const H = 440;
  const nodes = [];

  // Subtle background grid
  for (let gx = 95; gx < W; gx += 95) {
    nodes.push(
      svgEl("line", {
        x1: gx,
        y1: 0,
        x2: gx,
        y2: H,
        stroke: "var(--border)",
        "stroke-width": 1,
        "stroke-dasharray": "3 4",
      }),
    );
  }
  for (let gy = 73; gy < H; gy += 73) {
    nodes.push(
      svgEl("line", {
        x1: 0,
        y1: gy,
        x2: W,
        y2: gy,
        stroke: "var(--border)",
        "stroke-width": 1,
        "stroke-dasharray": "3 4",
      }),
    );
  }

  const scaleLabel = $("mapScaleLabel");
  if (!tz.has_coords) {
    if (scaleLabel) scaleLabel.textContent = "Awaiting GNSS fix";
    nodes.push(
      svgEl(
        "text",
        {
          x: W / 2,
          y: H / 2 - 6,
          "text-anchor": "middle",
          fill: "var(--text-dim)",
          "font-size": 14,
          "font-family": "ui-monospace, monospace",
        },
        "No advisory GNSS fix yet",
      ),
    );
    nodes.push(
      svgEl(
        "text",
        {
          x: W / 2,
          y: H / 2 + 16,
          "text-anchor": "middle",
          fill: "var(--text-faint)",
          "font-size": 11.5,
          "font-family": "ui-monospace, monospace",
        },
        "Connect a GNSS-equipped node or click Live Demo · Zero third-party tiles",
      ),
    );
    svg.replaceChildren(...nodes);
    return;
  }

  const ownLat = tz.lat_e5 / 1e5;
  const ownLon = tz.lon_e5 / 1e5;
  const hAccM = g.hacc_mm > 0 ? g.hacc_mm / 1000 : 0;
  const allPts = [
    ...state.map.breadcrumbs,
    ...state.map.peerPositions.filter((p) => Number.isFinite(p.lat) && Number.isFinite(p.lon)),
    { lat: ownLat, lon: ownLon },
  ];
  const mpp = chooseMapScaleMetersPerPx(allPts, hAccM, W, H, state.map.zoomFactor);
  const scaleBar = formatNiceScaleBar(mpp, 110);
  if (scaleLabel) {
    scaleLabel.textContent = `${ownLat.toFixed(5)}, ${ownLon.toFixed(5)} · ${mpp.toFixed(2)} m/px`;
  }

  // Breadcrumb trail polyline (in-memory only)
  if (state.map.breadcrumbs.length >= 2) {
    const ptsStr = state.map.breadcrumbs
      .map((pt) => {
        const p = projectLocalEquirectangular(pt.lat, pt.lon, ownLat, ownLon, mpp, W, H);
        return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
      })
      .join(" ");
    nodes.push(
      svgEl("polyline", {
        points: ptsStr,
        fill: "none",
        stroke: "#38bdf8",
        "stroke-width": 2.2,
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      }),
    );
  }

  // Typed peer-position markers (scaffolded; empty until RFC-0002 §4.2 lands)
  for (const peer of state.map.peerPositions) {
    if (!Number.isFinite(peer.lat) || !Number.isFinite(peer.lon)) continue;
    const pp = projectLocalEquirectangular(peer.lat, peer.lon, ownLat, ownLon, mpp, W, H);
    if (Number.isFinite(peer.hacc_m) && peer.hacc_m > 0) {
      nodes.push(
        svgEl("circle", {
          cx: pp.x.toFixed(1),
          cy: pp.y.toFixed(1),
          r: Math.max(4, Math.min(180, metersToPx(peer.hacc_m, mpp))).toFixed(1),
          fill: "rgba(34, 197, 94, 0.08)",
          stroke: "#22c55e",
          "stroke-width": 1.2,
          "stroke-dasharray": "4 3",
        }),
      );
    }
    nodes.push(
      svgEl("circle", {
        cx: pp.x.toFixed(1),
        cy: pp.y.toFixed(1),
        r: 5.5,
        fill: "#22c55e",
        stroke: "var(--bg)",
        "stroke-width": 1.5,
      }),
    );
    nodes.push(
      svgEl(
        "text",
        {
          x: (pp.x + 8).toFixed(1),
          y: (pp.y + 4).toFixed(1),
          fill: "var(--text)",
          "font-size": 11,
          "font-family": "ui-monospace, monospace",
        },
        String(peer.label || peer.id || "peer").slice(0, 24),
      ),
    );
  }

  // Own hAcc ring + marker at viewport center
  const cx = W / 2;
  const cy = H / 2;
  if (hAccM > 0) {
    const rPx = Math.max(6, Math.min(180, metersToPx(hAccM, mpp)));
    nodes.push(
      svgEl("circle", {
        cx,
        cy,
        r: rPx.toFixed(1),
        fill: "rgba(200, 98, 46, 0.12)",
        stroke: "var(--accent, #c8622e)",
        "stroke-width": 1.5,
        "stroke-dasharray": "5 4",
      }),
    );
  }
  nodes.push(
    svgEl("circle", {
      cx,
      cy,
      r: 7,
      fill: "var(--accent, #c8622e)",
      stroke: "var(--bg)",
      "stroke-width": 2,
    }),
  );
  nodes.push(
    svgEl(
      "text",
      {
        x: cx + 11,
        y: cy + 4,
        fill: "var(--text)",
        "font-size": 11.5,
        "font-weight": 700,
        "font-family": "ui-monospace, monospace",
      },
      `SELF${hAccM > 0 ? ` ±${hAccM.toFixed(1)}m` : ""}`,
    ),
  );

  // North indicator (top-right)
  nodes.push(
    svgEl(
      "text",
      {
        x: W - 26,
        y: 26,
        "text-anchor": "middle",
        fill: "var(--text-dim)",
        "font-size": 12,
        "font-weight": 700,
        "font-family": "ui-monospace, monospace",
      },
      "N ↑",
    ),
  );

  // Metric scale bar (bottom-left)
  const sbX = 20;
  const sbY = H - 22;
  nodes.push(
    svgEl("line", {
      x1: sbX,
      y1: sbY,
      x2: (sbX + scaleBar.px).toFixed(1),
      y2: sbY,
      stroke: "var(--text)",
      "stroke-width": 2.2,
    }),
  );
  nodes.push(
    svgEl(
      "text",
      {
        x: sbX,
        y: sbY - 6,
        fill: "var(--text-dim)",
        "font-size": 11,
        "font-family": "ui-monospace, monospace",
      },
      scaleBar.label,
    ),
  );

  svg.replaceChildren(...nodes);
}

function renderOpenSos() {
  const badge = $("badgeOpenSos");
  if (badge) badge.textContent = String(state.openSos.entries.length);
  const banner = $("openSosAlarmBanner");
  const bTitle = $("openSosBannerTitle");
  const bSub = $("openSosBannerSub");
  if (banner) {
    banner.className = state.openSos.alarmActive ? "open-sos-banner alarm" : "open-sos-banner";
  }
  if (bTitle) {
    bTitle.textContent = state.openSos.alarmActive
      ? "ACTIVE SOS DISTRESS ALARM (0x81)"
      : "NO ACTIVE SOS ALARM";
  }
  if (bSub) {
    bSub.textContent = state.openSos.alarmActive
      ? "Verified 0x81 DISTRESS received. Click Silence Alarm to acknowledge."
      : "DISTRESS_TEST drills and standalone DISTRESS_KEY companions remain silent.";
  }
  const list = $("openSosList");
  if (!list) return;
  while (list.firstChild) list.removeChild(list.firstChild);
  if (state.openSos.entries.length === 0) {
    const empty = document.createElement("div");
    empty.className = "section-sub";
    empty.textContent = "No verified Open/SOS frames received yet.";
    list.appendChild(empty);
    return;
  }
  for (const e of state.openSos.entries) {
    const row = document.createElement("div");
    row.className = e.alarm
      ? "open-sos-item alarm"
      : e.isDrill
        ? "open-sos-item drill"
        : "open-sos-item";
    const meta = document.createElement("div");
    meta.className = "mono";
    meta.textContent = `[${e.kindName}] src=${e.srcId} pow=${e.powBits} rssi=${e.rssi}`;
    const body = document.createElement("div");
    body.textContent = stripBidiControls(e.text || "");
    row.appendChild(meta);
    row.appendChild(body);
    list.appendChild(row);
  }
}

function renderAll() {
  renderHeader();
  renderChat();
  renderOpenSos();
  renderTopology();
  renderMap();
  renderBridge();
  renderRadio();
}

function switchView(name) {
  state.activeView = name;
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.getAttribute("data-view") === name);
  });
  document.querySelectorAll(".view").forEach((el) => {
    el.classList.toggle("active", el.id === `view-${name}`);
  });
  const mainPane = document.querySelector(".main-pane");
  if (mainPane) mainPane.scrollTop = 0;
  if (name === "radio") renderSparkline();
  if (name === "topology") renderTopology();
  if (name === "map") renderMap();
}

// ---------------------------------------------------------------------------
// Wire Up UI Events
// ---------------------------------------------------------------------------
function init() {
  applyTheme(state.theme);

  $("btnSerial").onclick = connectSerial;
  $("btnBle").onclick = connectBle;
  $("btnSim").onclick = startSimulator;
  $("btnDisconnect").onclick = disconnectAll;
  $("btnTheme").onclick = () => applyTheme(state.theme === "dark" ? "light" : "dark");

  document.querySelectorAll(".nav-item").forEach((el) => {
    el.onclick = () => switchView(el.getAttribute("data-view"));
  });

  $("chatFilters").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".chip-btn");
    if (!btn) return;
    state.chatFilter = btn.getAttribute("data-filter");
    $("chatFilters").querySelectorAll(".chip-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderChat();
  });

  $("chatSearch").addEventListener("input", (ev) => {
    state.chatSearch = ev.target.value;
    renderChat();
  });

  $("msgList").addEventListener("click", (ev) => {
    const card = ev.target.closest(".msg-card");
    if (!card) return;
    state.selectedMsgId = Number(card.getAttribute("data-msgid"));
    renderChat();
  });

  function syncComposerMode() {
    const mode = $("sendMode").value;
    const isLoRaDm = mode === "dm";
    const isBle = mode === "ble_group" || mode === "ble_dm";
    $("dmTargetSelect").style.display = isLoRaDm ? "" : "none";
    $("chkOkToBridge").disabled = isBle;
    if (isBle) $("chkOkToBridge").checked = false;
    const placeholders = {
      group: "Type Mode A Ed25519-signed LoRa group message…",
      ble_group: "Type encrypted BLE 5.0 Piconet group message…",
      dm: "Type Noise_IK forward-secret LoRa DM…",
      ble_dm: "Type encrypted BLE 5.0 Piconet DM…",
    };
    $("chatInput").placeholder = placeholders[mode] || "Type encrypted Kestrel message…";
  }
  $("sendMode").addEventListener("change", syncComposerMode);
  syncComposerMode();

  $("chatForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const txt = $("chatInput").value.trim();
    if (!txt) return;
    const mode = $("sendMode").value;
    const okBr = $("chkOkToBridge").checked;
    const target = $("dmTargetSelect").value;
    if (mode === "group") {
      await sendCommand(`${okBr ? "group_bridge" : "group"} ${txt}`);
    } else if (mode === "ble_group") {
      await sendCommand(`ble_group ${txt}`);
    } else if (mode === "dm") {
      if (!target) { alert("Select a verified peer for Direct DM."); return; }
      await sendCommand(`${okBr ? "dm_bridge" : "dm"} ${target} ${txt}`);
    } else if (mode === "ble_dm") {
      await sendCommand(`ble_dm ${txt}`);
    }
    $("chatInput").value = "";
  });

  $("btnSyncFilter").onclick = () => {
    const map = { all: "all", kestrel: "ks", meshtastic: "ext", meshcore: "ext", reticulum: "ext", ble: "ble", rf: "all" };
    sendCommand(`filter ${map[state.chatFilter] || "all"}`);
  };
  $("btnBeaconTop").onclick = () => sendCommand("beacon");
  $("btnTopoBeacon").onclick = () => sendCommand("beacon");
  $("btnTopoBleBeacon").onclick = () => sendCommand("ble_beacon");
  $("btnRefreshState").onclick = () => sendCommand("json_state");
  const ulBtn = $("btnToggleBleUplink");
  if (ulBtn) {
    ulBtn.onclick = () => {
      if (state.ble.uplink_en) {
        sendCommand("ble_uplink off");
      } else {
        const raw = ($("uplinkTargetInput")?.value || "").trim().toLowerCase();
        if (!/^[0-9a-f]{16}$/.test(raw) || /^0+$/.test(raw)) {
          alert("Slot 3 cross-link uplink requires a non-zero 16-hex 64-bit target NodeId (verified by BleLinkAuth).");
          $("uplinkTargetInput")?.focus();
          return;
        }
        sendCommand(`ble_uplink on ${raw}`);
      }
    };
  }
  const brBtn = $("btnToggleBleLoraBridge");
  if (brBtn) {
    brBtn.onclick = () => {
      sendCommand(`ble_bridge ${state.ble.bridge_en ? "off" : "on"}`);
    };
  }

  $("peerTableBody").addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-act]");
    if (!btn) return;
    const act = btn.getAttribute("data-act");
    const id = btn.getAttribute("data-id");
    if (act === "pair") sendCommand(`dm_init ${id}`);
    else if (act === "pin") sendCommand(`pin ${id}`);
    else if (act === "inspect-peer") { state.selectedPeerId = id; renderTopology(); }
  });

  $("btnToggleGwMaster").onclick = () => sendCommand(`gw_bridge ${state.bridge.master ? "off" : "on"}`);
  $("btnToggleOpaque").onclick = () => sendCommand(`bridge ${state.bridge.opaque ? "off" : "on"}`);

  $("ruleForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const kinds = ($("rKindText").checked ? 1 : 0) | ($("rKindPos").checked ? 2 : 0) | ($("rKindTel").checked ? 4 : 0);
    if (!kinds) { alert("Enable at least one payload kind."); return; }
    const dstTag = $("rDstTag").value.trim();
    if (!dstTag) {
      alert("Exact Dest Tag is required (RFC-0006 §5 prohibits wildcard destination tags).");
      $("rDstTag").focus();
      return;
    }
    const cmd = [
      "gw_rule_add",
      $("rId").value,
      $("rSrcFam").value,
      $("rSrcTag").value.trim() || "*",
      $("rDstFam").value,
      dstTag,
      kinds,
      $("rMaxTier").value,
      $("rMaxHops").value,
      $("rRate").value,
    ].join(" ");
    sendCommand(cmd);
  });

  $("rulesTableBody").addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-delrule]");
    if (!btn) return;
    sendCommand(`gw_rule_del ${btn.getAttribute("data-delrule")}`);
  });

  $("gwTestForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const cmd = `ble_gw ${$("gwTestTag").value.trim()} ${$("gwTestTier").value} ${$("gwTestSender").value.trim()} ${$("gwTestText").value.trim()}`;
    sendCommand(cmd);
  });

  $("btnPollWd").onclick = () => sendCommand("rx_watchdog");
  $("txPwrSlider").addEventListener("input", (ev) => {
    const v = Number(ev.target.value);
    const pa = state.radio.pa_gain_tenths || 0;
    if (pa > 0) {
      const outT = v * 10 + pa;
      $("txPwrLabel").textContent = `${outT >= 0 ? "+" : ""}${(outT / 10).toFixed(1)} dBm out (drive ${v >= 0 ? "+" : ""}${v} dBm)`;
    } else {
      $("txPwrLabel").textContent = `${v >= 0 ? "+" : ""}${v} dBm`;
    }
  });
  $("btnApplyTxPwr").onclick = () => sendCommand(`txpwr ${$("txPwrSlider").value}`);
  const regBtn = $("btnApplyRegion");
  if (regBtn) {
    regBtn.onclick = () => {
      const code = ($("regionSelect")?.value || "").trim().toLowerCase();
      if (!VALID_REGIONS.has(code)) {
        if (typeof alert === "function") alert("Select a regulatory region first.");
        return;
      }
      if (
        typeof confirm === "function" &&
        !confirm(`Set regulatory region to "${code.toUpperCase()}" and enable LoRa TX per local rules?`)
      ) {
        return;
      }
      sendCommand(`region ${code}`);
    };
  }

  $("geoForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const utc = Math.floor(Date.now() / 1000);
    sendCommand(`loc ${$("geoLat").value} ${$("geoLon").value} ${utc}`);
  });
  $("btnBrowserGeo").onclick = () => {
    if (!("geolocation" in navigator)) { alert("Browser Geolocation unavailable."); return; }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        $("geoLat").value = pos.coords.latitude.toFixed(4);
        $("geoLon").value = pos.coords.longitude.toFixed(4);
        const utc = Math.floor(Date.now() / 1000);
        sendCommand(`loc ${pos.coords.latitude.toFixed(4)} ${pos.coords.longitude.toFixed(4)} ${utc}`);
      },
      (err) => alert(`Geolocation error: ${err.message}`),
    );
  };
  $("btnTzAuto").onclick = () => sendCommand("tz auto");

  $("btnDevThemeDark").onclick = () => { applyTheme("dark"); sendCommand("theme dark"); };
  $("btnDevThemeLight").onclick = () => { applyTheme("light"); sendCommand("theme light"); };
  document.querySelectorAll("button[data-devpage]").forEach((b) => {
    b.onclick = () => sendCommand(`page ${b.getAttribute("data-devpage")}`);
  });
  $("btnSetRole").onclick = () => sendCommand(`role ${$("roleSelect").value}`);
  $("btnSavePeers").onclick = () => sendCommand("save_peers");
  $("btnSaveReplay").onclick = () => sendCommand("save_replay");
  $("btnRekey").onclick = () => sendCommand("rekey");
  $("btnDsiStat").onclick = () => sendCommand("dsi_stat");

  if ($("btnQueryGnss")) $("btnQueryGnss").onclick = () => sendCommand("gnss");
  if ($("btnMapZoomIn")) {
    $("btnMapZoomIn").onclick = () => {
      state.map.zoomFactor = Math.max(0.15, state.map.zoomFactor * 0.65);
      renderMap();
    };
  }
  if ($("btnMapZoomOut")) {
    $("btnMapZoomOut").onclick = () => {
      state.map.zoomFactor = Math.min(20.0, state.map.zoomFactor * 1.5);
      renderMap();
    };
  }
  if ($("btnMapAutoFit")) {
    $("btnMapAutoFit").onclick = () => {
      state.map.zoomFactor = 1.0;
      renderMap();
    };
  }
  if ($("btnMapClearTrail")) {
    $("btnMapClearTrail").onclick = () => {
      state.map.breadcrumbs.length = 0;
      renderMap();
    };
  }

  if ($("btnOpenStatus")) $("btnOpenStatus").onclick = () => sendCommand("open_status");
  if ($("btnOpenSilence")) {
    $("btnOpenSilence").onclick = () => {
      state.openSos.alarmActive = false;
      renderOpenSos();
      sendCommand("open_silence");
    };
  }
  if ($("btnSosArm")) {
    $("btnSosArm").onclick = () => {
      handleSosArmClick();
    };
  }
  if ($("btnSosArmTest")) $("btnSosArmTest").onclick = () => sendCommand("sos_arm test");
  if ($("btnSosAbort")) $("btnSosAbort").onclick = () => sendCommand("sos_abort");
  if ($("btnSosCancel")) $("btnSosCancel").onclick = () => sendCommand("sos_cancel");
  if ($("btnSosDrop")) $("btnSosDrop").onclick = () => sendCommand("sos_drop_responder");
  if ($("openComposeForm")) {
    $("openComposeForm").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const armChk = $("chkOpenArmOnce");
      const urgChk = $("chkOpenUrgent");
      const inp = $("openComposeInput");
      if (!armChk || !armChk.checked || !inp) return;
      const text = stripBidiControls(inp.value).trim();
      const isUrgent = Boolean(urgChk && urgChk.checked);
      // Never-sticks rule: unconditionally clear one-shot arm checkbox on every submit!
      armChk.checked = false;
      if (urgChk) urgChk.checked = false;
      if (!text) return;
      sendCommand(isUrgent ? `open_urgent ${text}` : `open_tx ${text}`);
      inp.value = "";
    });
  }

  $("consoleToggle").onclick = () => $("consoleDrawer").classList.toggle("open");
  $("rawCmdForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const v = $("rawCmdInput").value.trim();
    if (!v) return;
    sendCommand(v);
    $("rawCmdInput").value = "";
  });

  renderAll();
}

function handleSosArmClick() {
  const region = state.radio?.region;
  const regionUnset =
    !state.radio?.region_set ||
    !region ||
    region === "UNSET" ||
    region === "RX-ONLY" ||
    region === "—";
  if (regionUnset) {
    logConsole(
      "[KESTREL OPEN] Region is UNSET — select your region now if able; SOS activates automatically after 10 s if unanswered.",
    );
  }
  return sendCommand("sos_arm");
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  init();
}

export const __testHooks = {
  state,
  applyJsonState,
  handleParsedSerial,
  pushMessage,
  recordBreadcrumb,
  connectSerial,
  disconnectAll,
  renderHeader,
  renderChat,
  renderOpenSos,
  renderInspector,
  renderTopology,
  renderMap,
  renderBridge,
  renderRadio,
  renderAll,
  sendCommand,
  handleSosArmClick,
};
