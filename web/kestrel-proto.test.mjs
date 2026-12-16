// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import test from "node:test";
import {
  BLE_AUTH_MAX_FRAME_LEN,
  BleChunkReassembler,
  KS_BLE_UUIDS,
  chunkBleFrame,
  decodeKestrelHeader,
  decodeKslfSummary,
  decodePiconetInfo,
  familyMeta,
  formatUtcOffset,
  parseSerialLine,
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
  assert.equal(sanitizeUtcOffset("<script>"), "+00:00");
});

test("BleChunkFramer + BleChunkReassembler support 549-byte KSLF envelope and reject >549 B", () => {
  assert.equal(BLE_AUTH_MAX_FRAME_LEN, 549);
  const kslf = new Uint8Array(549);
  kslf.set([0x4b, 0x53, 0x4c, 0x46, 2, 0x01], 0); // "KSLF" v2 flags=1
  new DataView(kslf.buffer).setUint32(6, 77, true);
  for (let i = 10; i < kslf.length; i++) kslf[i] = (i * 19) & 0xff;
  const chunks = chunkBleFrame(kslf, 9, 0, 244);
  const rx = new BleChunkReassembler();
  let res = null;
  for (const c of chunks) res = rx.push(c, 5000);
  assert.ok(res);
  assert.deepEqual(res.frame, kslf);
  const summary = decodeKslfSummary(res.frame);
  assert.deepEqual(summary, { magic: "KSLF", version: 2, flags: 1, seq: 77, totalLen: 549 });

  assert.throws(() => chunkBleFrame(new Uint8Array(550), 1, 0, 244), /invalid BLE frame len/);
});

test("decodeKestrelHeader rejects RFC-0002 invalid hop_limit > hop_start and zero epoch/seq", () => {
  const mk = (hopLimit, hopStart, epoch, seq) => {
    const raw = new Uint8Array(26);
    const dv = new DataView(raw.buffer);
    dv.setUint8(0, hopLimit);
    dv.setUint8(6, 0x10);
    dv.setUint8(7, hopStart);
    dv.setUint16(20, epoch, true);
    dv.setUint32(22, seq, true);
    return raw;
  };
  assert.equal(decodeKestrelHeader(mk(3, 2, 1, 1)), null);
  assert.equal(decodeKestrelHeader(mk(0, 0, 0, 1)), null);
  assert.equal(decodeKestrelHeader(mk(0, 0, 1, 0)), null);
  assert.ok(decodeKestrelHeader(mk(0, 0, 1, 1)));
});
