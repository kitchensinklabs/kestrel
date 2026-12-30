// SPDX-License-Identifier: Apache-2.0 OR MIT
// Kestrel Console UI Security & Parity Test Suite (closes CI baseline item C9).
// Verifies zero-innerHTML DOM construction, strict textContent rendering of adversarial
// mesh-sourced strings, zero secret persistence in browser storage, CSP & offline assets,
// and CRLF serial command-injection sanitization.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

class MockTextNode {
  constructor(data) {
    this.nodeType = 3;
    this.textContent = String(data);
  }
}

class MockElement {
  constructor(tagName, ns = null) {
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this.namespaceURI = ns;
    this.attributes = new Map();
    this.children = [];
    this.style = {};
    this.className = "";
    this.value = "";
    this.disabled = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this._text = "";
    this.listeners = new Map();
  }

  set innerHTML(_v) {
    throw new Error(`SECURITY VIOLATION: innerHTML assignment attempted on <${this.tagName}>`);
  }
  set outerHTML(_v) {
    throw new Error(`SECURITY VIOLATION: outerHTML assignment attempted on <${this.tagName}>`);
  }
  insertAdjacentHTML() {
    throw new Error(`SECURITY VIOLATION: insertAdjacentHTML called on <${this.tagName}>`);
  }

  get textContent() {
    if (this.children.length === 0) return this._text;
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }
  get firstChild() {
    return this.children[0] || null;
  }

  setAttribute(k, v) {
    if (String(k).toLowerCase().startsWith("on")) {
      throw new Error(`SECURITY VIOLATION: inline event handler attribute ${k} set on <${this.tagName}>`);
    }
    this.attributes.set(k, String(v));
    if (k === "class") this.className = String(v);
  }
  getAttribute(k) {
    return this.attributes.get(k) ?? null;
  }
  appendChild(node) {
    if (!node || (node.nodeType !== 1 && node.nodeType !== 3)) {
      throw new TypeError("appendChild requires a MockElement or MockTextNode");
    }
    this.children.push(node);
    return node;
  }
  removeChild(node) {
    const idx = this.children.indexOf(node);
    if (idx >= 0) this.children.splice(idx, 1);
    return node;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this._text = "";
    for (const n of nodes) {
      this.children.push(typeof n === "string" ? new MockTextNode(n) : n);
    }
  }
  addEventListener(type, fn) {
    this.listeners.set(type, fn);
  }
  dispatchEvent() {}
  focus() {}
}

function collectElements(node, out = []) {
  if (node && node.nodeType === 1) {
    out.push(node);
    for (const ch of node.children) collectElements(ch, out);
  }
  return out;
}

function installMockDom() {
  const byId = new Map();
  const ids = [
    "connText", "connDot", "btnDisconnect", "btnTheme", "clockChip", "rfChip",
    "miniBoard", "miniBuild", "miniId", "miniRole", "miniKenc", "miniTxRx", "miniBle",
    "badgeChat", "badgePeers", "badgeGnss", "badgeRules", "badgeEpoch", "badgeWd",
    "msgList", "dmTargetSelect", "inspectorBody", "topoSvg", "mapSvg", "mapScaleLabel",
    "mapFix", "mapSv", "mapHacc", "mapUbx", "mapSpoof", "mapJam", "mapLat", "mapLon",
    "mapAlt", "mapSpeed", "mapHeading",
    "mapTrailCount", "mapPeerList", "piconetHubCard",
    "uplinkTargetInput", "btnToggleBleUplink", "hubSummaryText", "piconetSlotsGrid",
    "bleLoraBridgeCard", "bleBridgeBudgetText", "btnToggleBleLoraBridge",
    "peerTableBody", "peerDetailBody", "statGwMaster", "btnToggleGwMaster",
    "btnToggleOpaque", "statGwRules", "statGwAllow", "statGwDrop", "rulesTableBody",
    "wdBase", "wdFloor", "wdPre", "wdDeaf", "wdCrc", "rfFreq", "rfModem", "rfSync",
    "rfRegion", "rfSilicon", "rfLastLink", "txPwrSlider", "txPwrLabel",
    "regionSelect", "btnApplyRegion", "geoClock", "geoOffset", "geoLat", "geoLon",
    "rssiCanvas", "sparkLegend", "consoleCount", "consoleLog", "sendMode", "chatInput",
  ];
  for (const id of ids) byId.set(id, new MockElement("div"));

  globalThis.document = {
    documentElement: new MockElement("html"),
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    createElementNS: (ns, tag) => new MockElement(tag, ns),
    createTextNode: (t) => new MockTextNode(t),
    querySelectorAll: () => [],
    querySelector: () => null,
  };
  return byId;
}

const byId = installMockDom();
const { __testHooks } = await import("./app.js");

test("static security audit: web JS modules use zero HTML sinks/eval and persist only theme", () => {
  const forbiddenSinkRe =
    /\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|setHTMLUnsafe|DOMParser|createContextualFragment|\bsrcdoc\b|\beval\s*\(|new\s+Function\b|\[\s*["'](?:inner|outer)["']\s*\+/;
  for (const file of ["app.js", "kestrel-proto.js"]) {
    const src = fs.readFileSync(path.join(__dirname, file), "utf8");
    assert.equal(forbiddenSinkRe.test(src), false, `forbidden HTML/eval sink found in web/${file}`);
  }
  const appSrc = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  const lsMatches = [...appSrc.matchAll(/localStorage\.(?:get|set)Item\(\s*["']([^"']+)["']/g)].map((m) => m[1]);
  assert.ok(lsMatches.length > 0);
  for (const key of lsMatches) {
    assert.equal(key, "kestrel_theme", `unexpected localStorage key: ${key}`);
  }
  assert.equal(/sessionStorage|indexedDB/i.test(appSrc), false);
});

test("static security audit: web/index.html enforces CSP + Trusted Types, AU915 916.800 MHz, empty region default, and all 11 boards", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  assert.match(html, /http-equiv="Content-Security-Policy"/i);
  assert.match(html, /script-src 'self'/i);
  assert.match(html, /form-action 'none'/i);
  assert.match(html, /require-trusted-types-for 'script'/i);
  // W2: AU915 must display 916.800 MHz (firmware routing.rs parity).
  assert.match(html, /value="au915"[^>]*>AU915 — 916\.800 MHz/);
  // W6: regionSelect must start with an empty default option.
  assert.match(html, /<select id="regionSelect"[^>]*>\s*<option value="">/);
  // W9: all 11 shipping targets named.
  for (const board of [
    "T-Display-P4", "T-Deck", "T5-S3 Pro", "T3-S3", "XIAO-S3",
    "Station G2", "Heltec Wireless Paper v1.1", "T-Dongle-S3",
    "T-Echo v1", "T-Echo Lite", "nRF52840 Dongle",
  ]) {
    assert.ok(html.includes(board), `index.html missing board in list: ${board}`);
  }
  const urls = [...html.matchAll(/https?:\/\/[^\s"'<>]+/gi)].map((m) => m[0]);
  for (const u of urls) {
    assert.equal(u, "http://www.w3.org/2000/svg", `index.html must not reference remote URL: ${u}`);
  }
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "index.html must not contain inline event handlers");
});

test("Map View v1: web/index.html CSP policy is strictly unchanged (zero loosening) and contains no fake peer consent toggles", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  const expectedCsp =
    `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script';" />`;
  assert.ok(html.includes(expectedCsp), "CSP meta tag must remain strictly unchanged");

  // Extract view-map section and ensure zero consent checkboxes/toggles exist before RFC-0002 §4.2.
  const mapStart = html.indexOf('id="view-map"');
  const mapEnd = html.indexOf("</section>", mapStart);
  assert.ok(mapStart > 0 && mapEnd > mapStart);
  const mapSection = html.slice(mapStart, mapEnd);
  assert.equal(/<input\b/i.test(mapSection), false, "view-map must not add pre-RFC-0002 consent toggle inputs");
  assert.match(mapSection, /RFC-0002 §4\.2/);
});

test("Map View v1: renders own fix, hAcc ring, in-memory breadcrumb trail, XSS-safe peer scaffold, and wipes trail on disconnect", async () => {
  await __testHooks.disconnectAll();
  assert.equal(__testHooks.state.map.breadcrumbs.length, 0);

  // Feed PR #38 companion `ok gnss` reply + second moved fix -> builds 2-point breadcrumb trail.
  __testHooks.handleParsedSerial({
    source: "raw",
    line: "ok gnss ubx=1 fix=3 fix_ok=1 sv=14 hacc_mm=1850 spoof=warn jam=crit jam_ind=210 rx_err=2 rx_ovf=1 has_coords=1 lat_e5=3780440 lon_e5=-12227120 tz_min=-480",
  });
  __testHooks.handleParsedSerial({
    source: "raw",
    line: "ok gnss ubx=1 fix=3 fix_ok=1 sv=15 hacc_mm=1500 spoof=warn jam=crit jam_ind=215 rx_err=2 rx_ovf=1 has_coords=1 lat_e5=3780540 lon_e5=-12227020 tz_min=-480 baud=115200 rx_ring_ovf=3 alt_m=42 spd_cms=1000 hdg_d10=2745",
  });
  assert.equal(__testHooks.state.map.breadcrumbs.length, 2);
  assert.equal(byId.get("badgeGnss").textContent, "!SPF");
  assert.equal(byId.get("mapFix").textContent, "3D Fix");
  assert.equal(byId.get("mapSv").textContent, "15");
  assert.equal(byId.get("mapHacc").textContent, "1.50 m");
  assert.equal(byId.get("mapUbx").textContent, "ACTIVE @ 115200 (err:2 ovf:1 ring:3)");
  assert.equal(byId.get("mapAlt").textContent, "42 m");
  assert.equal(byId.get("mapSpeed").textContent, "36.0 km/h");
  assert.equal(byId.get("mapHeading").textContent, "274.5°");
  assert.equal(byId.get("mapSpoof").textContent, "WARN");
  assert.equal(byId.get("mapJam").textContent, "CRIT (215)");

  // Inject an XSS payload into the typed peerPositions scaffold to prove strict textContent rendering.
  const xssLabel = `<img src=x onerror=alert(1)>`;
  __testHooks.state.map.peerPositions.push({
    id: "peer1",
    label: xssLabel,
    lat: 37.8049,
    lon: -122.2707,
    hacc_m: 12,
  });
  __testHooks.renderMap();

  const svgElems = collectElements(byId.get("mapSvg"));
  assert.ok(svgElems.some((n) => n.tagName === "POLYLINE"), "mapSvg must draw breadcrumb polyline");
  assert.ok(svgElems.some((n) => n.tagName === "CIRCLE"), "mapSvg must draw own marker and hAcc ring");
  for (const containerId of ["mapSvg", "mapPeerList"]) {
    for (const node of collectElements(byId.get(containerId))) {
      assert.equal(
        ["SCRIPT", "IMG", "IFRAME", "OBJECT", "EMBED", "A"].includes(node.tagName),
        false,
        `forbidden <${node.tagName}> in #${containerId}`,
      );
    }
  }
  assert.ok(byId.get("mapPeerList").textContent.includes(xssLabel));

  // Disconnect MUST wipe in-memory breadcrumbs, peer positions, GNSS telemetry, and geotz coords.
  await __testHooks.disconnectAll();
  assert.equal(__testHooks.state.map.breadcrumbs.length, 0);
  assert.equal(__testHooks.state.map.peerPositions.length, 0);
  assert.equal(__testHooks.state.gnss.ubx, false);
  assert.equal(__testHooks.state.gnss.fix, 0);
  assert.equal(__testHooks.state.gnss.fix_ok, false);
  assert.equal(__testHooks.state.geotz.has_coords, false);
  assert.equal(__testHooks.state.geotz.lat_e5, 0);
  assert.equal(__testHooks.state.geotz.lon_e5, 0);
  assert.equal(byId.get("mapTrailCount").textContent, "0 (RAM only)");
  assert.equal(byId.get("mapLat").textContent, "—");
  assert.equal(byId.get("mapLon").textContent, "—");
  assert.equal(byId.get("mapAlt").textContent, "—");
  assert.equal(byId.get("mapSpeed").textContent, "—");
  assert.equal(byId.get("mapHeading").textContent, "—");
  assert.equal(byId.get("geoLat").value, "");
  assert.equal(byId.get("geoLon").value, "");
});

test("Map View v1: breadcrumb bounds (J7), 2 m dedup (J8), 200-point cap (J2), and applyJsonState range guard", async () => {
  await __testHooks.disconnectAll();

  // J7 + applyJsonState range guard: hostile out-of-range JSON state fails closed in both state.geotz and trail.
  __testHooks.applyJsonState({
    type: "state",
    geotz: { has_coords: true, lat_e5: 99999999, lon_e5: -12227120, offset_min: -480, utc: "-08:00" },
  });
  __testHooks.renderMap();
  assert.equal(__testHooks.state.geotz.has_coords, false);
  assert.equal(__testHooks.state.geotz.lat_e5, 0);
  assert.equal(__testHooks.state.map.breadcrumbs.length, 0);
  assert.equal(byId.get("mapLat").textContent, "—");

  // Direct defense-in-depth range checks inside recordBreadcrumb (kills J7 directly).
  assert.equal(__testHooks.recordBreadcrumb(999.99999, -122.2712, 1.5), false);
  assert.equal(__testHooks.recordBreadcrumb(-90.1, 0, 1.5), false);
  assert.equal(__testHooks.recordBreadcrumb(37.8, 180.1, 1.5), false);
  assert.equal(__testHooks.recordBreadcrumb(37.8, -180.1, 1.5), false);
  assert.equal(__testHooks.state.map.breadcrumbs.length, 0);

  // J8: 2 m de-duplication drops a second fix ~1 m away and keeps a fix ~11 m away.
  assert.equal(__testHooks.recordBreadcrumb(37.8044, -122.2712, 2.0), true);
  assert.equal(__testHooks.recordBreadcrumb(37.804409, -122.2712, 1.8), false); // ~1.0 m north
  assert.equal(__testHooks.state.map.breadcrumbs.length, 1);
  assert.equal(__testHooks.recordBreadcrumb(37.8045, -122.2712, 1.5), true); // ~11.1 m north
  assert.equal(__testHooks.state.map.breadcrumbs.length, 2);

  // J2: 200-point in-memory ring cap (250 distinct points > 2 m apart -> capped at 200, newest retained).
  await __testHooks.disconnectAll();
  for (let i = 0; i < 250; i++) {
    const lat = 37.0 + i * 0.0001; // ~11.1 m per step
    assert.equal(__testHooks.recordBreadcrumb(lat, -122.0, 1.0), true);
  }
  assert.equal(__testHooks.state.map.breadcrumbs.length, 200);
  assert.ok(Math.abs(__testHooks.state.map.breadcrumbs[0].lat - (37.0 + 50 * 0.0001)) < 1e-9);
  assert.ok(Math.abs(__testHooks.state.map.breadcrumbs[199].lat - (37.0 + 249 * 0.0001)) < 1e-9);
  await __testHooks.disconnectAll();
});

test("Map View v1: physical USB serial unplug (stream error or EOF) wipes breadcrumbs and coordinates", async () => {
  await __testHooks.disconnectAll();
  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  const runUnplugCase = async (mode) => {
    let streamController;
    const encoder = new TextEncoder();
    const readable = new ReadableStream({
      start(controller) {
        streamController = controller;
      },
    });
    const writable = new WritableStream({ write() {} });
    const fakePort = {
      readable,
      writable,
      open: async () => {},
      close: async () => {},
    };
    Object.defineProperty(globalThis, "navigator", {
      value: { serial: { requestPort: async () => fakePort } },
      configurable: true,
    });

    await __testHooks.connectSerial();
    assert.equal(__testHooks.state.transport, "serial");

    // Stream a live GNSS fix over serial and wait for it to be processed.
    streamController.enqueue(
      encoder.encode(
        "ok gnss ubx=1 fix=3 fix_ok=1 sv=14 hacc_mm=1500 spoof=ok jam=ok jam_ind=8 rx_err=0 rx_ovf=0 has_coords=1 lat_e5=3780440 lon_e5=-12227120 tz_min=-480\n",
      ),
    );
    for (let i = 0; i < 20 && __testHooks.state.map.breadcrumbs.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(__testHooks.state.map.breadcrumbs.length, 1);
    assert.equal(__testHooks.state.geotz.has_coords, true);

    // Simulate physical USB cable yank (error) or clean serial EOF (close).
    if (mode === "error") {
      streamController.error(new Error("The device has been lost."));
    } else {
      streamController.close();
    }
    for (let i = 0; i < 30 && __testHooks.state.transport !== "none"; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(__testHooks.state.transport, "none");
    assert.equal(__testHooks.state.map.breadcrumbs.length, 0);
    assert.equal(__testHooks.state.geotz.has_coords, false);
    assert.equal(__testHooks.state.geotz.lat_e5, 0);
    assert.equal(__testHooks.state.geotz.lon_e5, 0);
    assert.equal(__testHooks.state.gnss.ubx, false);
    assert.equal(__testHooks.state.gnss.fix_ok, false);
    assert.equal(byId.get("mapTrailCount").textContent, "0 (RAM only)");
    assert.equal(byId.get("mapLat").textContent, "—");
  };

  try {
    await runUnplugCase("error");
    await runUnplugCase("eof");
  } finally {
    await __testHooks.disconnectAll();
    if (prevDesc) {
      Object.defineProperty(globalThis, "navigator", prevDesc);
    } else {
      delete globalThis.navigator;
    }
  }
});

test("mesh-sourced XSS payloads render strictly as text nodes with zero injected elements", () => {
  const xssPayloads = [
    `<img src=x onerror=alert(1)>`,
    `<script>alert("pwn")</script>`,
    `"><svg onload=alert(2)>`,
    `<a href="javascript:alert(3)">click</a>`,
  ];

  __testHooks.applyJsonState({
    type: "state",
    board: xssPayloads[0],
    build: "4e082a2",
    flavour: "prod",
    node_id: "cbff8051a73113ec",
    role: xssPayloads[1],
    epoch: 7,
    kenc: true,
    radio: { ok: true, region: "US915", region_set: true, tx_ok: true, freq_hz: 917250000, sf: 9, bw_khz: 500, cr: 5, sync: "0x5464" },
    geotz: { has_coords: true, lat_e5: 3780440, lon_e5: -12227120, utc: xssPayloads[2], hh: 12, mm: 34 },
    ble: {
      connected: true,
      hub: true,
      slots_max: 4,
      verified: 1,
      peers: [{ slot: 0, id: xssPayloads[3], verified: true, rssi: -45 }],
    },
    bridge: {
      master: true,
      opaque: false,
      allow: 1,
      drop: 0,
      rules: [{ id: 0, sf: 1, st: xssPayloads[0], df: 0, dt: xssPayloads[1], kinds: 1, tier: 2, hops: 1, rate: 10 }],
    },
    peers: [{ id: "2be498e8d701046d", ep: 5, nh: 0, dm: true, sas: 123456, pin: true, ble: false }],
    chat: [],
  });

  for (const payload of xssPayloads) {
    __testHooks.pushMessage({
      kind: "gw_rx",
      fam: 1,
      net: payload,
      tier: 3,
      ble: false,
      hops: 1,
      rssi: -70,
      snr10: 50,
      from: payload,
      text: payload,
    });
  }

  __testHooks.state.selectedMsgId = __testHooks.state.messages[0].id;
  __testHooks.state.selectedPeerId = "2be498e8d701046d";
  __testHooks.renderAll();

  // Check every rendered container for forbidden injected tags (script, img, iframe, a).
  for (const containerId of ["msgList", "inspectorBody", "topoSvg", "piconetSlotsGrid", "peerTableBody", "peerDetailBody", "rulesTableBody"]) {
    const root = byId.get(containerId);
    const elems = collectElements(root);
    for (const node of elems) {
      assert.equal(["SCRIPT", "IMG", "IFRAME", "OBJECT", "EMBED", "A"].includes(node.tagName), false, `unexpected <${node.tagName}> inside #${containerId}`);
    }
  }

  // Confirm the literal text of the XSS payload survived intact as textContent (not parsed as HTML).
  const chatText = byId.get("msgList").textContent;
  for (const payload of xssPayloads) {
    assert.ok(chatText.includes(payload), `chat textContent must preserve literal string: ${payload}`);
  }
  assert.ok(byId.get("inspectorBody").textContent.includes(xssPayloads[0]));
  assert.ok(byId.get("rulesTableBody").textContent.includes(xssPayloads[0].slice(0, 16)));
  assert.equal(byId.get("miniBuild").textContent, "4e082a2 (prod)");
  // Hostile geotz.utc must be rejected to "+00:00".
  assert.equal(__testHooks.state.geotz.utc, "+00:00");
});

test("sendCommand neutralizes CRLF and control-byte serial injection", async () => {
  __testHooks.state.transport = "none";
  __testHooks.state.consoleLines.length = 0;
  await __testHooks.sendCommand("group hello\r\nfactory_reset\x00\x1b");
  assert.equal(__testHooks.state.consoleLines.length, 1);
  assert.equal(__testHooks.state.consoleLines[0].includes("\r"), false);
  assert.equal(__testHooks.state.consoleLines[0].includes("\n"), false);
  assert.ok(__testHooks.state.consoleLines[0].endsWith("> group hello factory_reset"));
});

test("W4 & W7: exact [KESTREL ERR] plaintext_cli_disabled surfaces prod notice (chat text cannot spoof) and non-string JSON event fields never throw", () => {
  // Negative check: mesh chat text containing "plaintext_cli_disabled" MUST NOT flip connection UI to Prod.
  byId.get("connText").textContent = "USB Serial · 115200";
  __testHooks.state.consoleLines.length = 0;
  __testHooks.handleParsedSerial({
    source: "log",
    tag: "GROUP_RX",
    kv: { from: "2be4", text: "plaintext_cli_disabled" },
    line: "[KESTREL GROUP_RX] from=2be4 text=plaintext_cli_disabled",
  });
  __testHooks.handleParsedSerial({
    source: "raw",
    line: "plaintext_cli_disabled",
  });
  assert.equal(byId.get("connText").textContent, "USB Serial · 115200");
  assert.equal(__testHooks.state.consoleLines.some((l) => l.includes("[KESTREL PROD]")), false);

  // Positive check: exact firmware `[KESTREL ERR] plaintext_cli_disabled (use @KS Noise_XX companion)`.
  __testHooks.handleParsedSerial({
    source: "log",
    tag: "ERR",
    kv: {},
    line: "[KESTREL ERR] plaintext_cli_disabled (use @KS Noise_XX companion)",
  });
  assert.match(byId.get("connText").textContent, /Prod \(use kestrel-cli Noise_XX\)/);
  assert.ok(__testHooks.state.consoleLines.some((l) => l.includes("[KESTREL PROD]")));

  const beforeCount = __testHooks.state.messages.length;
  __testHooks.handleParsedSerial({
    source: "json",
    data: { type: "event", kind: 123, fam: "bad", tag: { x: 1 }, tier: "bad", from: 42, text: null },
  });
  assert.equal(__testHooks.state.messages.length, beforeCount + 1);
  const last = __testHooks.state.messages[__testHooks.state.messages.length - 1];
  assert.equal(last.from, "?");
  assert.equal(last.text, "");
  assert.equal(last.tier, 3);
});

test("Open/SOS (0x6) SPA view: isolated from private chat, drill/key silent, 0x81 alarms & strips bidi/XSS", async () => {
  const { parseSerialLine } = await import("./kestrel-proto.js");
  // Ensure Open/SOS DOM nodes exist in the shared mock DOM.
  for (const id of ["badgeOpenSos", "openSosAlarmBanner", "openSosBannerTitle", "openSosBannerSub", "openSosList"]) {
    if (!byId.has(id)) {
      byId.set(id, new MockElement("div"));
    }
  }

  __testHooks.state.messages.length = 0;
  __testHooks.state.openSos.entries.length = 0;
  __testHooks.state.openSos.alarmActive = false;

  // 1. DISTRESS_TEST (0x84) drill and DISTRESS_KEY (0x82) stay silent and never enter private chat.
  __testHooks.handleParsedSerial(
    parseSerialLine("[KESTREL OPEN_RX] kind=0x84 src=0102030405060708 pow=0 alarm=true relay=false rssi=-85 text=DRILL"),
  );
  __testHooks.handleParsedSerial(
    parseSerialLine("[KESTREL OPEN_RX] kind=0x82 src=0102030405060708 pow=0 alarm=true relay=false rssi=-85 text="),
  );
  assert.equal(__testHooks.state.openSos.alarmActive, false);
  assert.equal(__testHooks.state.messages.length, 0);

  // 2. Genuine DISTRESS (0x81) sets alarm, strips bidi override U+202E, and renders XSS strictly as text.
  __testHooks.handleParsedSerial(
    parseSerialLine(
      "[KESTREL OPEN_RX] kind=0x81 src=aabbccddeeff0011 pow=0 alarm=true relay=true rssi=-92 text=<img src=x onerror=alert(1)>\u202ESOS",
    ),
  );
  assert.equal(__testHooks.state.openSos.alarmActive, true);
  assert.equal(__testHooks.state.messages.length, 0);
  const openList = byId.get("openSosList");
  assert.ok(openList);
  assert.equal(openList.children.length, 3);
  const rendered = openList.textContent;
  assert.ok(rendered.includes("<img src=x onerror=alert(1)>SOS"));
  assert.equal(rendered.includes("\u202E"), false);
  assert.equal(byId.get("openSosBannerTitle").textContent, "ACTIVE SOS DISTRESS ALARM (0x81)");
});

test("F-19: Open/SOS SPA command dispatch emits valid firmware bench-dev commands", async () => {
  await __testHooks.disconnectAll();
  const sent = [];
  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const readable = new ReadableStream({ start() {} });
  const writable = new WritableStream({
    write(chunk) {
      sent.push(new TextDecoder().decode(chunk));
    },
  });
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serial: {
        async requestPort() {
          return {
            async open() {},
            async close() {},
            readable,
            writable,
          };
        },
      },
    },
  });
  try {
    await __testHooks.connectSerial();
    const acceptedCmds = [
      "open_status",
      "sos_arm",
      "sos_arm test",
      "sos_abort",
      "sos_cancel",
      "open_silence",
      "sos_drop_responder",
    ];
    for (const cmd of acceptedCmds) {
      await __testHooks.sendCommand(cmd);
    }
    const joined = sent.join("");
    for (const cmd of acceptedCmds) {
      assert.ok(joined.includes(`${cmd}\n`), `expected SPA to emit valid firmware command: ${cmd}`);
    }
  } finally {
    await __testHooks.disconnectAll();
    if (prevDesc) {
      Object.defineProperty(globalThis, "navigator", prevDesc);
    } else {
      delete globalThis.navigator;
    }
  }
});

test("DE-07: Arm SOS handler uses state.radio.region/region_set and logConsole without throwing", async () => {
  await __testHooks.disconnectAll();
  const appSrc = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
  assert.equal(/\bappendConsole\b/.test(appSrc), false, "web/app.js must not reference undefined appendConsole");
  assert.equal(/\bstate\.region\b/.test(appSrc), false, "web/app.js must use state.radio.region, not state.region");

  const sent = [];
  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const readable = new ReadableStream({ start() {} });
  const writable = new WritableStream({
    write(chunk) {
      sent.push(new TextDecoder().decode(chunk));
    },
  });
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serial: {
        async requestPort() {
          return {
            async open() {},
            async close() {},
            readable,
            writable,
          };
        },
      },
    },
  });
  try {
    await __testHooks.connectSerial();

    // 1. Fresh/unset region (firmware emits region="RX-ONLY", region_set=false): logs notice and emits sos_arm.
    __testHooks.state.consoleLines.length = 0;
    __testHooks.applyJsonState({ type: "state", radio: { region: "RX-ONLY", region_set: false } });
    await __testHooks.handleSosArmClick();
    assert.ok(
      __testHooks.state.consoleLines.some((l) => l.includes("[KESTREL OPEN] Region is UNSET")),
      "unset region must log UNSET notice via logConsole",
    );
    assert.equal(sent.join("").match(/^sos_arm\n/gm)?.length, 1);

    // 2. Configured region (e.g. US915, region_set=true): emits sos_arm cleanly with no false UNSET notice.
    __testHooks.state.consoleLines.length = 0;
    __testHooks.applyJsonState({ type: "state", radio: { region: "US915", region_set: true } });
    await __testHooks.handleSosArmClick();
    assert.equal(
      __testHooks.state.consoleLines.some((l) => l.includes("[KESTREL OPEN] Region is UNSET")),
      false,
      "configured region must not log false UNSET notice",
    );
    assert.equal(sent.join("").match(/^sos_arm\n/gm)?.length, 2);
  } finally {
    await __testHooks.disconnectAll();
    if (prevDesc) {
      Object.defineProperty(globalThis, "navigator", prevDesc);
    } else {
      delete globalThis.navigator;
    }
  }
});
