// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  BLE_AUTH_ENV_HDR_LEN,
  BLE_AUTH_ENV_OVERHEAD,
  BLE_AUTH_EXACT_MAX_FRAME_LEN,
  BLE_AUTH_FRAME_VER,
  BLE_AUTH_MAX_FRAME_LEN,
  BLE_AUTH_MIN_FRAME_LEN,
  BLE_CHANNEL_AUTH_WIRE,
  BLE_MAX_FRAME_LEN,
  BleChunkReassembler,
  KS_BLE_UUIDS,
  chooseMapScaleMetersPerPx,
  chunkBleFrame,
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
  stripBidiControls,
  triggersDistressAlarm,
  projectLocalEquirectangular,
  sanitizeGnssState,
  sanitizeUtcOffset,
  trustMeta,
} from "./kestrel-proto.js";

test("KS-BLE-1 UUIDs match RFC-0006 BLAKE2s-128 deterministic constants", () => {
  assert.equal(KS_BLE_UUIDS.service, "61006c13-f5e0-4462-a5b0-4142258f333c");
  assert.equal(KS_BLE_UUIDS.tx, "206804d9-4dff-4267-b23b-33dba003c9a5");
  assert.equal(KS_BLE_UUIDS.rx, "196fb5e0-4054-4460-8d73-85570c63feed");
  assert.equal(KS_BLE_UUIDS.info, "0e5873c9-e074-4da4-95f1-919645649b10");
});

test("decodePiconetInfo parses 40-byte RFC-0006 record", () => {
  const buf = new Uint8Array(40);
  const dv = new DataView(buf.buffer);
  dv.setUint8(0, 1);
  buf.set([0xcb, 0xff, 0x80, 0x51, 0xa7, 0x31, 0x13, 0xec], 1);
  dv.setUint16(9, 0x000d, true); // HANDHELD | GATEWAY | BRIDGE_ENABLED
  dv.setUint32(11, 0x00000006, true);
  dv.setUint16(15, 255, true);
  const info = decodePiconetInfo(buf);
  assert.equal(info.nodeId, "cbff8051a73113ec");
  assert.deepEqual(info.roles, ["Handheld", "Gateway", "BridgeOn"]);
  assert.equal(info.maxFrameLen, 255);
});

test("BleChunkFramer + BleChunkReassembler multi-chunk round-trip at MTU=23 (20B payload)", () => {
  const payload = new Uint8Array(117);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 37) & 0xff;
  const chunks = chunkBleFrame(payload, 42, 0, 20);
  assert.equal(chunks.length, Math.ceil(117 / 16));
  const rx = new BleChunkReassembler();
  let res = null;
  for (const c of chunks) res = rx.push(c, 1000);
  assert.ok(res);
  assert.equal(res.channel, 0);
  assert.deepEqual(res.frame, payload);
});

test("decodeKestrelHeader extracts frame type, hops, consent, src_id, epoch, seq", () => {
  const raw = new Uint8Array(30);
  const dv = new DataView(raw.buffer);
  dv.setUint8(0, 2); // hop_limit
  dv.setUint8(1, 0); // transit_flags
  dv.setUint16(2, 0x1234, true); // next_hop
  dv.setUint16(4, 0, true); // relay_id
  // RFC-0002 byte 6: (version=1 << 4) | GroupData(0) = 0x10
  dv.setUint8(6, 0x10);
  // RFC-0002 byte 7: hop_start=3 | ok_to_bridge(0x10) | is_broadcast(0x20) | qos=1(0x40)
  dv.setUint8(7, 3 | 0x10 | 0x20 | 0x40);
  raw.set([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], 8);
  dv.setUint16(20, 77, true);
  dv.setUint32(22, 999, true);
  const hdr = decodeKestrelHeader(raw);
  assert.equal(hdr.frameTypeName, "GROUP_DATA");
  assert.equal(hdr.hopsTaken, 1);
  assert.equal(hdr.okToBridge, true);
  assert.equal(hdr.srcId, "0102030405060708");
  assert.equal(hdr.epoch, 77);
  assert.equal(hdr.seq, 999);
});

test("parseSerialLine handles [KESTREL_JSON] and human [KESTREL ...] lines", () => {
  const j = parseSerialLine('[KESTREL_JSON] {"type":"state","board":"t-display-p4","epoch":42}');
  assert.equal(j.source, "json");
  assert.equal(j.data.board, "t-display-p4");
  assert.equal(j.data.epoch, 42);

  const l = parseSerialLine("[KESTREL GROUP_RX] transport=LORA from=2be4 rssi=-52 text=hello world!");
  assert.equal(l.source, "log");
  assert.equal(l.tag, "GROUP_RX");
  assert.equal(l.kv.rssi, "-52");
  assert.equal(l.kv.text, "hello world!");
});

test("provenance & UTC offset formatters", () => {
  assert.equal(familyMeta(0).name, "Kestrel Native");
  assert.equal(familyMeta(1).name, "Meshtastic");
  assert.equal(familyMeta(2).name, "MeshCore");
  assert.equal(trustMeta(0).code, "T0");
  assert.equal(trustMeta(2).code, "T2");
  assert.equal(formatUtcOffset(-480), "-08:00");
  assert.equal(formatUtcOffset(345), "+05:45");
  assert.equal(sanitizeUtcOffset("-07:00"), "-07:00");
  assert.equal(sanitizeUtcOffset("-12:00"), "-12:00");
  assert.equal(sanitizeUtcOffset("+14:00"), "+14:00");
  assert.equal(sanitizeUtcOffset("+99:99"), "+00:00");
  assert.equal(sanitizeUtcOffset("+14:01"), "+00:00");
  assert.equal(sanitizeUtcOffset("-12:30"), "+00:00");
  assert.equal(sanitizeUtcOffset("<script>"), "+00:00");
});

test("W1 parity: KS-BLE-1 chunk layer caps at 512 B; KSLF v1 envelope is 64..=293 B (38 B overhead, 320 B buffer)", () => {
  assert.equal(BLE_MAX_FRAME_LEN, 512);
  assert.equal(BLE_AUTH_MAX_FRAME_LEN, 320);
  assert.equal(BLE_AUTH_ENV_OVERHEAD, 38);
  assert.equal(BLE_AUTH_MIN_FRAME_LEN, 64);
  assert.equal(BLE_AUTH_EXACT_MAX_FRAME_LEN, 293);
  assert.equal(BLE_AUTH_FRAME_VER, 1);
  assert.equal(BLE_CHANNEL_AUTH_WIRE, 3);

  // Chunk layer accepts 512 B and rejects 513 B.
  const maxChunkFrame = new Uint8Array(512);
  for (let i = 0; i < maxChunkFrame.length; i++) maxChunkFrame[i] = (i * 13) & 0xff;
  const maxChunks = chunkBleFrame(maxChunkFrame, 3, 0, 244);
  const rxMax = new BleChunkReassembler();
  let resMax = null;
  for (const c of maxChunks) resMax = rxMax.push(c, 4000);
  assert.ok(resMax);
  assert.deepEqual(resMax.frame, maxChunkFrame);
  assert.throws(() => chunkBleFrame(new Uint8Array(513), 1, 0, 244), /invalid BLE frame len/);

  // Valid KSLF v1 envelope (293 B = 22 B header + 255 B inner LoRa frame + 16 B MAC) on AuthWire channel 3.
  const kslf = new Uint8Array(293);
  kslf.set([0x4b, 0x53, 0x4c, 0x46, 1, 0x01], 0); // "KSLF" v1 flags=0x01
  new DataView(kslf.buffer).setUint32(6, 77, true);
  // Inner RFC-0002 GROUP_DATA header at offset 22 (non-zero src_id, is_broadcast=1).
  const innerDv = new DataView(kslf.buffer, BLE_AUTH_ENV_HDR_LEN, 255);
  innerDv.setUint8(0, 1); // hop_limit=1
  innerDv.setUint8(1, 0);
  innerDv.setUint8(6, 0x10); // v1 GROUP_DATA
  innerDv.setUint8(7, 2 | 0x20); // hop_start=2, is_broadcast=1
  kslf.set([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04], BLE_AUTH_ENV_HDR_LEN + 8);
  innerDv.setUint16(20, 5, true); // epoch=5
  innerDv.setUint32(22, 9, true); // seq=9

  const chunks = chunkBleFrame(kslf, 9, BLE_CHANNEL_AUTH_WIRE, 244);
  const rx = new BleChunkReassembler();
  let res = null;
  for (const c of chunks) res = rx.push(c, 5000);
  assert.ok(res);
  assert.equal(res.channel, BLE_CHANNEL_AUTH_WIRE);
  assert.deepEqual(res.frame, kslf);

  const summary = decodeKslfSummary(res.frame);
  assert.ok(summary);
  assert.equal(summary.magic, "KSLF");
  assert.equal(summary.version, 1);
  assert.equal(summary.flags, 1);
  assert.equal(summary.seq, 77);
  assert.equal(summary.totalLen, 293);
  assert.ok(summary.innerHeader);
  assert.equal(summary.innerHeader.srcId, "deadbeef01020304");
  assert.equal(summary.innerHeader.hopsTaken, 1);

  // Reject invalid KSLF envelopes: v2, reserved flags, seq=0, too short (<64), too long (>293).
  const badVer = new Uint8Array(kslf);
  badVer[4] = 2;
  assert.equal(decodeKslfSummary(badVer), null);

  const badFlags = new Uint8Array(kslf);
  badFlags[5] = 0x04;
  assert.equal(decodeKslfSummary(badFlags), null);

  const badSeq = new Uint8Array(kslf);
  new DataView(badSeq.buffer).setUint32(6, 0, true);
  assert.equal(decodeKslfSummary(badSeq), null);

  assert.equal(decodeKslfSummary(kslf.subarray(0, 63)), null);
  const tooLong = new Uint8Array(294);
  tooLong.set(kslf, 0);
  assert.equal(decodeKslfSummary(tooLong), null);
});

test("W5 parity: decodeKestrelHeader enforces all RFC-0002 §2.3 pre-crypto rules (1-9)", () => {
  const mkValidGroup = () => {
    const raw = new Uint8Array(26);
    const dv = new DataView(raw.buffer);
    dv.setUint8(0, 1); // hop_limit=1
    dv.setUint8(1, 0); // transit_flags=0
    dv.setUint8(6, 0x10); // v1 GROUP_DATA (0x0)
    dv.setUint8(7, 2 | 0x20); // hop_start=2, is_broadcast=1
    raw.set([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], 8);
    dv.setUint16(20, 1, true); // epoch=1
    dv.setUint32(22, 1, true); // seq=1
    return raw;
  };
  assert.ok(decodeKestrelHeader(mkValidGroup()));

  // Rule 1: MTU upper bound
  assert.equal(decodeKestrelHeader(new Uint8Array(513)), null);

  // Rule 2: reserved bits in byte 0 (0xF0) and byte 1 (0xFC) rejected
  const r2a = mkValidGroup();
  r2a[0] |= 0x10;
  assert.equal(decodeKestrelHeader(r2a), null);
  const r2b = mkValidGroup();
  r2b[1] |= 0x04;
  assert.equal(decodeKestrelHeader(r2b), null);

  // Rule 3: bad version / bad frame type (0x6 is OPEN; 0x7+ reserved)
  const r3a = mkValidGroup();
  r3a[6] = 0x20;
  assert.equal(decodeKestrelHeader(r3a), null);
  const r3b = mkValidGroup();
  r3b[6] = 0x17;
  assert.equal(decodeKestrelHeader(r3b), null);
  // OPEN (0x6) requires is_broadcast=1, want_ack=0, ok_to_bridge=0, and dst_tag=OPEN_TAG (75637842)
  const rOpenOk = mkValidGroup();
  rOpenOk[6] = 0x16;
  rOpenOk[7] = 2 | 0x20; // hop_start=2, broadcast=1, want_ack=0, ok_to_bridge=0
  rOpenOk.set([0x75, 0x63, 0x78, 0x42], 16);
  assert.equal(decodeKestrelHeader(rOpenOk)?.frameTypeName, "OPEN");
  const rOpenLegacyAscii = new Uint8Array(rOpenOk);
  rOpenLegacyAscii.set([0x4f, 0x50, 0x45, 0x4e], 16);
  assert.equal(decodeKestrelHeader(rOpenLegacyAscii), null);
  const rOpenBadTag = mkValidGroup();
  rOpenBadTag[6] = 0x16;
  rOpenBadTag[7] = 2 | 0x20;
  rOpenBadTag.set([0xde, 0xad, 0xbe, 0xef], 16);
  assert.equal(decodeKestrelHeader(rOpenBadTag), null);
  const rOpenBadBridge = mkValidGroup();
  rOpenBadBridge[6] = 0x16;
  rOpenBadBridge[7] = 2 | 0x20 | 0x10;
  rOpenBadBridge.set([0x4f, 0x50, 0x45, 0x4e], 16);
  assert.equal(decodeKestrelHeader(rOpenBadBridge), null);
  const rOpenBadAck = mkValidGroup();
  rOpenBadAck[6] = 0x16;
  rOpenBadAck[7] = 2 | 0x20 | 0x08;
  rOpenBadAck.set([0x4f, 0x50, 0x45, 0x4e], 16);
  assert.equal(decodeKestrelHeader(rOpenBadAck), null);

  // Rule 4: hop_limit > hop_start
  const r4 = mkValidGroup();
  r4[0] = 3;
  assert.equal(decodeKestrelHeader(r4), null);

  // Rule 5: src_id all-0x00 or all-0xFF rejected
  const r5a = mkValidGroup();
  r5a.fill(0x00, 8, 16);
  assert.equal(decodeKestrelHeader(r5a), null);
  const r5b = mkValidGroup();
  r5b.fill(0xff, 8, 16);
  assert.equal(decodeKestrelHeader(r5b), null);

  // Rule 6: epoch == 0 or seq == 0 rejected
  const r6a = mkValidGroup();
  new DataView(r6a.buffer).setUint16(20, 0, true);
  assert.equal(decodeKestrelHeader(r6a), null);
  const r6b = mkValidGroup();
  new DataView(r6b.buffer).setUint32(22, 0, true);
  assert.equal(decodeKestrelHeader(r6b), null);

  // Rule 7: LINK_CONTROL (0x5) with nonzero hops rejected; 0-hop accepted
  const r7bad = mkValidGroup();
  r7bad[6] = 0x15;
  r7bad[0] = 0;
  r7bad[7] = 1; // hop_start=1
  assert.equal(decodeKestrelHeader(r7bad), null);
  const r7ok = mkValidGroup();
  r7ok[6] = 0x15;
  r7ok[0] = 0;
  r7ok[7] = 0;
  assert.ok(decodeKestrelHeader(r7ok));

  // Rule 8: is_broadcast mismatch (GROUP_DATA without broadcast; DM_DATA with broadcast)
  const r8a = mkValidGroup();
  r8a[7] &= ~0x20;
  assert.equal(decodeKestrelHeader(r8a), null);
  const r8b = mkValidGroup();
  r8b[6] = 0x12; // DM_DATA with is_broadcast=1
  assert.equal(decodeKestrelHeader(r8b), null);
  r8b[7] &= ~0x20;
  assert.ok(decodeKestrelHeader(r8b));

  // Rule 9: ACK_RECEIPT (0x4) with want_ack=1 rejected; want_ack=0 accepted
  const r9 = mkValidGroup();
  r9[6] = 0x14;
  r9[7] = 1 | 0x08; // unicast, want_ack=1
  assert.equal(decodeKestrelHeader(r9), null);
  r9[7] = 1; // unicast, want_ack=0
  assert.ok(decodeKestrelHeader(r9));
});

test("RFC-0005 §2.2 v2 commit-reveal KAT vector parity (10_companion_noise_xx_v2.json)", () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const vecPath = path.resolve(here, "../tests/vectors/10_companion_noise_xx_v2.json");
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  assert.equal(vec.suite, "10_companion_noise_xx_v2");
  assert.equal(Buffer.from(vec.expected_msg1_hex, "hex").length, 32);
  assert.equal(Buffer.from(vec.expected_msg2_hex, "hex").length, 128);
  assert.equal(Buffer.from(vec.expected_msg3_hex, "hex").length, 80);
  assert.equal(Buffer.from(vec.nonce_c_hex, "hex").length, 16);
  assert.equal(Buffer.from(vec.nonce_r_hex, "hex").length, 16);
  const commit = crypto
    .createHash("blake2s256")
    .update(Buffer.from("kestrel-v2-sas-commit", "utf8"))
    .update(Buffer.from(vec.expected_h_commit_hex, "hex"))
    .update(Buffer.from(vec.nonce_r_hex, "hex"))
    .digest("hex");
  assert.equal(commit, vec.expected_commit_r_hex);
  assert.ok(Number.isInteger(vec.expected_sas_code) && vec.expected_sas_code >= 0 && vec.expected_sas_code < 1_000_000);
});

test("Map View v1: parseGnssReply handles bonded companion & bench-dev formats and rejects hostile values", () => {
  const comp = parseGnssReply(
    "ok gnss ubx=1 fix=3 fix_ok=1 sv=14 hacc_mm=1850 spoof=warn jam=crit jam_ind=215 rx_err=3 rx_ovf=1 has_coords=1 lat_e5=3777490 lon_e5=-12241940 tz_min=-480 baud=115200 rx_ring_ovf=2 alt_m=42 spd_cms=1345 hdg_d10=2745",
  );
  assert.deepEqual(comp, {
    gnss: {
      ubx: true,
      fix: 3,
      fix_ok: true,
      sv: 14,
      hacc_mm: 1850,
      spoof: "warn",
      jam: "crit",
      jam_ind: 215,
      rx_err: 3,
      rx_ovf: 1,
      baud: 115200,
      rx_ring_ovf: 2,
      alt_m: 42,
      spd_cms: 1345,
      hdg_d10: 2745,
    },
    has_coords: true,
    lat_e5: 3777490,
    lon_e5: -12241940,
    tz_min: -480,
  });

  const dbg = parseGnssReply(
    "[KESTREL GNSS] ubx=true fix=4 fix_ok=true sv=11 hacc_mm=920 spoof=ok jam=ok jam_ind=8 rx_err=0 rx_ovf=0 has_coords=true lat_e5=3780440 lon_e5=-12227120 tz_min=-420",
  );
  assert.equal(dbg.gnss.ubx, true);
  assert.equal(dbg.gnss.fix, 4);
  assert.equal(dbg.gnss.fix_ok, true);
  assert.equal(dbg.gnss.spoof, "ok");
  assert.equal(dbg.has_coords, true);

  // Hostile/invalid spoof/jam strings and out-of-range coordinates fail closed.
  const hostile = parseGnssReply(
    "ok gnss ubx=1 fix=99 fix_ok=0 sv=999 hacc_mm=-50 spoof=<script> jam=evil jam_ind=500 rx_err=-2 rx_ovf=99999 has_coords=1 lat_e5=99999999 lon_e5=-12241940 tz_min=9999 baud=99999999 rx_ring_ovf=99999 alt_m=99999 spd_cms=99999 hdg_d10=4000",
  );
  assert.equal(hostile.gnss.fix, 5);
  assert.equal(hostile.gnss.fix_ok, false);
  assert.equal(hostile.gnss.sv, 255);
  assert.equal(hostile.gnss.hacc_mm, 0);
  assert.equal(hostile.gnss.spoof, "unk");
  assert.equal(hostile.gnss.jam, "unk");
  assert.equal(hostile.gnss.jam_ind, 255);
  assert.equal(hostile.gnss.rx_err, 0);
  assert.equal(hostile.gnss.rx_ovf, 65535);
  assert.equal(hostile.gnss.baud, 921600);
  assert.equal(hostile.gnss.rx_ring_ovf, 65535);
  assert.equal(hostile.gnss.alt_m, 30000);
  assert.equal(hostile.gnss.spd_cms, 65535);
  assert.equal(hostile.gnss.hdg_d10, -1);
  assert.equal(hostile.has_coords, false);
  assert.equal(hostile.tz_min, null);

  // Omitted fix_ok MUST fail closed (false), never infer fix_ok=true from fix=3/4.
  const omittedFixOk = parseGnssReply("ok gnss ubx=1 fix=3 sv=12 hacc_mm=1200 __proto__=polluted");
  assert.equal(omittedFixOk.gnss.fix, 3);
  assert.equal(omittedFixOk.gnss.fix_ok, false);
  assert.equal(({}).polluted, undefined);
  assert.equal(sanitizeGnssState({ fix: 4 }).fix_ok, false);

  assert.equal(parseGnssReply("[KESTREL BOOT] board=t3-s3"), null);
  assert.deepEqual(sanitizeGnssState(null), {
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

  // Partial fallback (e.g. pre-car-mode object missing new fields) must merge defaults cleanly.
  const partialMerged = sanitizeGnssState(
    { ubx: true, fix: 3, fix_ok: true },
    { ubx: false, fix: 0, fix_ok: false },
  );
  assert.equal(partialMerged.ubx, true);
  assert.equal(partialMerged.fix, 3);
  assert.equal(partialMerged.fix_ok, true);
  assert.equal(partialMerged.baud, 0);
  assert.equal(partialMerged.rx_ring_ovf, 0);
  assert.equal(partialMerged.alt_m, 0);
  assert.equal(partialMerged.spd_cms, 0);
  assert.equal(partialMerged.hdg_d10, -1);
});

test("Map View v1: local equirectangular projection, antimeridian wrap, haversine, and scale bar", () => {
  // Origin projects to exact viewport center.
  const center = projectLocalEquirectangular(37.8044, -122.2712, 37.8044, -122.2712, 2.0, 760, 440);
  assert.equal(center.x, 380);
  assert.equal(center.y, 220);

  // Moving ~0.001 deg north (~111.19 m) decreases SVG y by ~55.6 px at 2 m/px.
  const north = projectLocalEquirectangular(37.8054, -122.2712, 37.8044, -122.2712, 2.0, 760, 440);
  assert.ok(Math.abs(north.x - 380) < 1e-6);
  assert.ok(north.northMeters > 110 && north.northMeters < 112.5);
  assert.ok(Math.abs(220 - north.y - north.northMeters / 2.0) < 1e-6);

  // Moving +0.001 deg east at lat 37.8 deg scales by cos(lat) (~87.8 m).
  const east = projectLocalEquirectangular(37.8044, -122.2702, 37.8044, -122.2712, 2.0, 760, 440);
  assert.ok(east.eastMeters > 86 && east.eastMeters < 90);
  assert.ok(east.x > 380);

  // Antimeridian wrap: +179.999 -> -179.999 is +0.002 deg east, NOT -359.998 deg west.
  const wrapEast = projectLocalEquirectangular(0, -179.999, 0, 179.999, 10.0, 760, 440);
  assert.ok(wrapEast.eastMeters > 200 && wrapEast.eastMeters < 240);
  // Reverse antimeridian wrap: -179.999 -> +179.999 is -0.002 deg west, NOT +359.998 deg east.
  const wrapWest = projectLocalEquirectangular(0, 179.999, 0, -179.999, 10.0, 760, 440);
  assert.ok(wrapWest.eastMeters < -200 && wrapWest.eastMeters > -240);

  // Haversine 1 deg meridian ~ 111.195 km.
  const d1deg = haversineMeters(0, 0, 1, 0);
  assert.ok(d1deg > 111_000 && d1deg < 111_400);

  assert.equal(metersToPx(10, 2.5), 4);
  assert.equal(metersToPx(-5, 2.5), 0);

  const mpp = chooseMapScaleMetersPerPx(
    [
      { lat: 37.8044, lon: -122.2712 },
      { lat: 37.8054, lon: -122.2702 },
    ],
    2.0,
    760,
    440,
  );
  assert.ok(mpp >= 0.1 && mpp <= 500);
  const bar = formatNiceScaleBar(mpp, 110);
  assert.ok(bar.meters >= 1 && bar.px >= 24 && bar.px <= 180);
  assert.match(bar.label, /^\d+(?:\.\d+)? (?:m|km)$/);
});

test("Open/SOS (0x6): bidi sanitizer, alarm guard (0x81 only), and OPEN_RX parser", () => {
  assert.equal(triggersDistressAlarm(0x81), true);
  assert.equal(triggersDistressAlarm(0x82), false); // standalone DISTRESS_KEY never alarms
  assert.equal(triggersDistressAlarm(0x83), false); // DISTRESS_CANCEL never alarms
  assert.equal(triggersDistressAlarm(0x84), false); // DISTRESS_TEST drill never alarms
  assert.equal(triggersDistressAlarm(0x01), false);
  assert.equal(triggersDistressAlarm(0x02), false);

  assert.equal(
    stripBidiControls("SOS\u202EELAS\u2066\u200F\r\n\t\x07OK"),
    "SOSELAS   OK",
  );

  const distressLine = parseSerialLine(
    "[KESTREL OPEN_RX] kind=0x81 src=0102030405060708 pow=0 alarm=true relay=true rssi=-95 text=NEED\u202EHELP",
  );
  const d = parseOpenRxLog(distressLine);
  assert.ok(d);
  assert.equal(d.kind, 0x81);
  assert.equal(d.kindName, "DISTRESS");
  assert.equal(d.alarm, true);
  assert.equal(d.isDrill, false);
  assert.equal(d.text, "NEEDHELP");

  // Even if a spoofed/malformed line claims alarm=true on DISTRESS_TEST (0x84) or DISTRESS_KEY (0x82),
  // parseOpenRxLog enforces triggersDistressAlarm(kind) === false!
  const drillLine = parseSerialLine(
    "[KESTREL OPEN_RX] kind=0x84 src=aabbccddeeff0011 pow=12 alarm=true relay=false rssi=-88 text=DRILL",
  );
  const dr = parseOpenRxLog(drillLine);
  assert.ok(dr);
  assert.equal(dr.kindName, "DISTRESS_TEST");
  assert.equal(dr.alarm, false);
  assert.equal(dr.isDrill, true);

  const keyLine = parseSerialLine(
    "[KESTREL OPEN_RX] kind=0x82 src=aabbccddeeff0011 pow=0 alarm=true relay=false rssi=-88 text=",
  );
  const dk = parseOpenRxLog(keyLine);
  assert.ok(dk);
  assert.equal(dk.alarm, false);
});
