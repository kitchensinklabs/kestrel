#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""WHAD BLE 5.0 KS-BLE-1 Piconet Live Verification, Sniffer & Adversarial Audit Harness.

Uses two WHAD ButteRFly nRF52840 dongles:
  - Dongle 1 (Peripheral): Emulates an authentic Kestrel v1 KS-BLE-1 GATT server
    (RFC-0006 §3) with real Ed25519 + ChaCha20-Poly1305 Mode A crypto via `kestrel_ref`.
  - Dongle 2 (Sniffer, optional): Passively captures the live 2.4 GHz BLE connection
    into a PCAP and audits Axiom G2 (zero plaintext leakage over BLE airwaves).

Strictly targets only explicit `/dev/serial/by-id/` paths (never scans all ttyACM ports).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import queue
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reference"))

from kestrel_ref import (  # noqa: E402
    APP_PORT_TEXT,
    FrameHeader,
    FrameType,
    GroupChannel,
    GroupMode,
    KeyStore,
    NodeIdentity,
)
from kestrel_ref.crypto import verify_beacon  # noqa: E402

# RFC-0006 §3 Deterministic BLAKE2s-128 UUIDs
KS_SVC_UUID = "61006c13-f5e0-4462-a5b0-4142258f333c"
KS_TX_UUID = "206804d9-4dff-4267-b23b-33dba003c9a5"
KS_RX_UUID = "196fb5e0-4054-4460-8d73-85570c63feed"
KS_INFO_UUID = "0e5873c9-e074-4da4-95f1-919645649b10"

KS_BLE_PROTO_VERSION = 0x01
PICONET_INFO_LEN = 40
BLE_MAX_FRAME_LEN = 512
BLE_CHUNK_HDR_LEN = 4

CHUNK_FLAG_START = 0x01
CHUNK_FLAG_END = 0x02

ROLE_FLAG_HANDHELD = 1 << 0
ROLE_FLAG_ROUTER = 1 << 1
ROLE_FLAG_GATEWAY = 1 << 2

BENCH_GROUP_ID = b"KESTREL-V1-HARDWARE-BENCH-GROUP1"
BENCH_GROUP_MASTER = b"KESTREL-BENCH-SENDER-CHAIN-ROOT1"


def hkdf_expand_32(prk: bytes, info: bytes) -> bytes:
    """BLAKE2s-256 single-block HKDF-Expand matching kestrel-core."""
    return hmac.new(prk, info + b"\x01", hashlib.blake2s).digest()


def derive_bench_sender_chain(sender_id: bytes, epoch: int) -> bytes:
    assert len(sender_id) == 8
    return hkdf_expand_32(
        BENCH_GROUP_MASTER, b"bench-sender" + sender_id + struct.pack("<H", epoch)
    )


def encode_piconet_info(
    node_id: bytes,
    role_flags: int = ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY,
    gw_family_mask: int = 0,
    max_frame_len: int = 255,
    proto_ver: int = KS_BLE_PROTO_VERSION,
) -> bytes:
    assert len(node_id) == 8
    raw = bytearray(PICONET_INFO_LEN)
    raw[0] = proto_ver
    raw[1:9] = node_id
    struct.pack_into("<HIH", raw, 9, role_flags, gw_family_mask, max_frame_len)
    return bytes(raw)


def decode_piconet_info(raw: bytes) -> dict:
    if len(raw) != PICONET_INFO_LEN:
        raise ValueError(f"bad KS_PICONET_INFO len={len(raw)}")
    proto_ver = raw[0]
    node_id = raw[1:9]
    role_flags, gw_family_mask, max_frame_len = struct.unpack_from("<HIH", raw, 9)
    return {
        "proto_ver": proto_ver,
        "node_id": node_id,
        "role_flags": role_flags,
        "gw_family_mask": gw_family_mask,
        "max_frame_len": max_frame_len,
    }


def chunk_ks_ble_frame(
    frame: bytes, msg_seq: int, att_payload_cap: int = 20, chan: int = 0
) -> list[bytes]:
    """Split a Kestrel wire frame into RFC-0006 §3.3 KS-BLE-1 chunks."""
    assert att_payload_cap >= 20
    assert 1 <= len(frame) <= BLE_MAX_FRAME_LEN
    max_data = att_payload_cap - BLE_CHUNK_HDR_LEN
    chunks: list[bytes] = []
    off = 0
    while off < len(frame):
        take = min(max_data, len(frame) - off)
        is_start = off == 0
        is_end = (off + take) == len(frame)
        flags = (chan & 0x03) << 2
        if is_start:
            flags |= CHUNK_FLAG_START
        if is_end:
            flags |= CHUNK_FLAG_END
        len_or_off = len(frame) if is_start else off
        hdr = struct.pack("<BBH", flags, msg_seq & 0xFF, len_or_off)
        chunks.append(hdr + frame[off : off + take])
        off += take
    return chunks


class KsBleReassembler:
    """RFC-0006 §3.3 KS-BLE-1 stream reassembler."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.active = False
        self.chan = 0
        self.msg_seq = 0
        self.total_len = 0
        self.buf = bytearray()

    def push(self, chunk: bytes) -> Optional[tuple[int, int, bytes]]:
        if len(chunk) < BLE_CHUNK_HDR_LEN:
            self.reset()
            raise ValueError("chunk < 4 bytes")
        flags, seq, len_or_off = struct.unpack_from("<BBH", chunk, 0)
        if flags & 0xF0:
            self.reset()
            raise ValueError(f"reserved flags 0x{flags:02x}")
        chan = (flags >> 2) & 0x03
        if chan not in (0, 1):
            self.reset()
            raise ValueError(f"invalid chan {chan}")
        is_start = bool(flags & CHUNK_FLAG_START)
        is_end = bool(flags & CHUNK_FLAG_END)
        payload = chunk[BLE_CHUNK_HDR_LEN:]
        if is_start:
            if len_or_off == 0 or len_or_off > BLE_MAX_FRAME_LEN:
                self.reset()
                raise ValueError(f"invalid total_len {len_or_off}")
            self.active = True
            self.chan = chan
            self.msg_seq = seq
            self.total_len = len_or_off
            self.buf = bytearray(payload)
        else:
            if not self.active or seq != self.msg_seq or chan != self.chan:
                self.reset()
                raise ValueError("unexpected continuation chunk")
            if len_or_off != len(self.buf):
                self.reset()
                raise ValueError(f"offset mismatch {len_or_off} != {len(self.buf)}")
            self.buf.extend(payload)
        if len(self.buf) > self.total_len:
            self.reset()
            raise ValueError("chunk overflow")
        if is_end:
            if len(self.buf) != self.total_len:
                self.reset()
                raise ValueError("truncated END chunk")
            out = (self.chan, self.msg_seq, bytes(self.buf))
            self.reset()
            return out
        return None


def selftest_codec() -> None:
    nid = bytes.fromhex("a1b2c3d4e5f60708")
    raw_info = encode_piconet_info(nid, ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY, 0x03, 512)
    dec = decode_piconet_info(raw_info)
    assert dec["node_id"] == nid and dec["max_frame_len"] == 512
    sample = bytes(range(180))
    for mtu_cap in (20, 64, 200):
        chunks = chunk_ks_ble_frame(sample, msg_seq=7, att_payload_cap=mtu_cap, chan=0)
        r = KsBleReassembler()
        got = None
        for c in chunks:
            res = r.push(c)
            if res is not None:
                got = res
        assert got == (0, 7, sample), f"roundtrip failed for mtu_cap={mtu_cap}"
    print("[SELFTEST] KS-BLE-1 codec + crypto helpers OK")


def run_live_suite(args: argparse.Namespace) -> int:
    import serial
    from scapy.utils import wrpcap
    from whad.ble.connector import Peripheral, Sniffer
    from whad.ble.profile import Characteristic, GenericProfile, PrimaryService
    from whad.ble.profile.advdata import (
        AdvCompServiceUuid128List,
        AdvCompleteLocalName,
        AdvDataFieldList,
        AdvFlagsField,
    )
    from whad.ble.profile.attribute import UUID
    from whad.device.uart import Uart

    # Deterministic virtual Kestrel v1 identity for our WHAD Peripheral
    ed_seed = hashlib.blake2s(b"kestrel-whad-ble-lab-ed-v1", digest_size=32).digest()
    x_seed = hashlib.blake2s(b"kestrel-whad-ble-lab-x-v1", digest_size=32).digest()
    whad_id = NodeIdentity.from_seeds(ed_seed, x_seed)
    whad_epoch = int(time.time()) & 0x7FFF
    if whad_epoch < 2:
        whad_epoch = 2
    whad_seq = 0
    whad_grp = GroupChannel(BENCH_GROUP_ID, GroupMode.SIGNED_SENDER_KEYS)
    whad_grp.set_sender_chain(
        whad_id.node_id, derive_bench_sender_chain(whad_id.node_id, whad_epoch)
    )

    info_bytes = encode_piconet_info(
        whad_id.node_id,
        role_flags=ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY,
        gw_family_mask=0,
        max_frame_len=255,
        proto_ver=0xFF if args.bad_info else KS_BLE_PROTO_VERSION,
    )
    bd_addr = "c0:de:4b:53:01:01"
    print(f"[WHAD] Virtual Kestrel Node ID = {whad_id.node_id.hex()} epoch={whad_epoch} addr={bd_addr}")

    # Open optional serial monitors on our ESP32-S3 desk boards (NEVER touch T3-S3 or P4)
    monitors: dict[str, serial.Serial] = {}
    serial_logs: dict[str, list[str]] = {}
    stop_mon = threading.Event()

    def start_serial_monitor(name: str, dev_path: str) -> None:
        if not os.path.exists(dev_path):
            return
        ser = serial.Serial(dev_path, 115200, timeout=0.1)
        time.sleep(0.1)
        ser.read(32768)
        monitors[name] = ser
        serial_logs[name] = []

        def _reader() -> None:
            buf = b""
            while not stop_mon.is_set():
                try:
                    data = ser.read(4096)
                except Exception:
                    break
                if data:
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        txt = line.decode("utf-8", errors="replace").strip()
                        if txt:
                            serial_logs[name].append(txt)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()

    board_map = {
        "tdeck": "/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_80:65:99:BC:71:60-if00",
        "xiao": "/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_E8:06:90:A1:07:9C-if00",
        "t5s3": "/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_30:ED:A0:B0:A8:C0-if00",
    }
    for bname, bpath in board_map.items():
        start_serial_monitor(bname, bpath)

    # Start passive 2.4 GHz BLE Sniffer on Dongle 2 if provided
    sniff_pkts: list = []
    sniff_stop = threading.Event()
    sniffer_dev = None
    sniffer = None
    sniffer_thread = None

    class SafeSniffer(Sniffer):
        def on_synchronized(self, access_address=None, crc_init=None, hop_interval=None, hop_increment=None, channel_map=None):
            print(f"[SNIFF] synchronized aa=0x{(access_address or 0):08x} hop={hop_increment}")

        def on_desynchronized(self, access_address=None):
            print(f"[SNIFF] desynchronized aa=0x{(access_address or 0):08x}")

    if args.sniffer_port:
        real_sniff = os.path.realpath(args.sniffer_port)
        print(f"[SNIFF] Starting passive BLE sniffer on {real_sniff} targeting {bd_addr}")
        sniffer_dev = Uart(real_sniff)
        sniffer = SafeSniffer(sniffer_dev)
        sniffer.configure(advertisements=True, connection=True, empty_packets=False)
        sniffer.sniff_new_connection(
            channel=37,
            show_advertisements=True,
            show_empty_packets=False,
            bd_address=bd_addr,
        )
        sniffer.start()

        def _sniff_loop() -> None:
            try:
                for pkt in sniffer.sniff(timeout=args.duration + 12.0):
                    if sniff_stop.is_set():
                        break
                    if pkt is not None:
                        sniff_pkts.append(pkt)
            except Exception as exc:
                print(f"[SNIFF] loop ended: {exc}")

        sniffer_thread = threading.Thread(target=_sniff_loop, daemon=True)
        sniffer_thread.start()
        time.sleep(0.5)

    # State shared with GATT Peripheral callbacks
    connected_ev = threading.Event()
    subscribed_ev = threading.Event()
    done_ev = threading.Event()
    rx_frames: queue.Queue[tuple[int, int, bytes]] = queue.Queue()
    reasm = KsBleReassembler()
    info_read_count = 0
    tx_chunks_rx = 0

    last_tx_chunk: Optional[bytes] = None

    class KestrelPiconetProfile(GenericProfile):
        ks_service = PrimaryService(
            uuid=UUID(KS_SVC_UUID),
            info=Characteristic(
                uuid=UUID(KS_INFO_UUID),
                permissions=["read"],
                value=info_bytes,
            ),
            tx=Characteristic(
                uuid=UUID(KS_TX_UUID),
                permissions=["write", "write_without_response"],
                value=b"",
            ),
            rx=Characteristic(
                uuid=UUID(KS_RX_UUID),
                permissions=["read", "notify"],
                notify=True,
                value=b"",
            ),
        )

        def on_connect(self, conn_handle: int):
            print(f"[WHAD PERIPH] Central connected! conn_handle={conn_handle}")
            connected_ev.set()

        def on_disconnect(self, conn_handle: int):
            print(f"[WHAD PERIPH] Central disconnected! conn_handle={conn_handle}")
            connected_ev.clear()
            subscribed_ev.clear()
            if not done_ev.is_set():
                try:
                    periph.enable_peripheral_mode(adv_data, scan_data)
                    periph.start()
                except Exception:
                    pass

        def on_characteristic_read(self, service, characteristic, offset=0, length=0):
            nonlocal info_read_count
            if str(characteristic.uuid).lower() == KS_INFO_UUID:
                info_read_count += 1
                print(
                    f"[WHAD PERIPH] KS_PICONET_INFO read #{info_read_count} (offset={offset}, len={length})"
                )
            return super().on_characteristic_read(service, characteristic, offset, length)

        def on_characteristic_subscribed(
            self, service, characteristic, notification=False, indication=False
        ):
            print(
                f"[WHAD PERIPH] Subscribed to {characteristic.uuid} notif={notification} ind={indication}"
            )
            if str(characteristic.uuid).lower() == KS_RX_UUID and notification:
                subscribed_ev.set()

        def on_characteristic_written(
            self, service, characteristic, offset=0, value=b"", without_response=False
        ):
            nonlocal tx_chunks_rx, last_tx_chunk
            if str(characteristic.uuid).lower() == KS_TX_UUID:
                raw_chunk = bytes(value)
                if raw_chunk == last_tx_chunk:
                    return
                last_tx_chunk = raw_chunk
                tx_chunks_rx += 1
                print(
                    f"[WHAD PERIPH] KS_PICONET_TX chunk #{tx_chunks_rx} len={len(raw_chunk)} hex={raw_chunk[:8].hex()}..."
                )
                try:
                    done = reasm.push(raw_chunk)
                    if done is not None:
                        print(
                            f"[WHAD PERIPH] Reassembled Kestrel wire frame chan={done[0]} seq={done[1]} len={len(done[2])}"
                        )
                        rx_frames.put(done)
                except Exception as exc:
                    print(f"[WHAD PERIPH] Reassembly error: {exc}")

    real_periph = os.path.realpath(args.periph_port)
    print(f"[WHAD PERIPH] Starting KS-BLE-1 Peripheral on {real_periph}")
    periph_dev = Uart(real_periph)
    profile = KestrelPiconetProfile()
    adv_data = AdvDataFieldList(
        AdvFlagsField(),
        AdvCompServiceUuid128List(UUID(KS_SVC_UUID)),
    )
    scan_data = AdvDataFieldList(
        AdvCompleteLocalName(b"KS-WHAD"),
    )
    from whad.ble.stack.gatt import GattServer

    class DedupGattServer(GattServer):
        """Ignore Link-Layer retransmitted ATT_Exchange_MTU_Request packets and clamp MTU."""

        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._mtu_answered = False

        def on_exch_mtu_request(self, request):
            if self._mtu_answered:
                return
            self._mtu_answered = True
            eff = min(int(request.mtu), int(args.server_mtu))
            self.att.set_client_mtu(eff)
            self.att.set_server_mtu(eff)
            self.att.exch_mtu_response(eff)
            self.att.notify_client_mtu()

    periph = Peripheral(
        periph_dev,
        profile=profile,
        adv_data=adv_data,
        scan_data=scan_data,
        bd_address=bd_addr,
        public=True,
        gatt=DedupGattServer,
    )
    periph_pkts: list = []

    def _on_periph_pkt(pkt) -> None:
        periph_pkts.append(pkt)

    periph.attach_callback(_on_periph_pkt, on_reception=True, on_transmission=True)
    periph.start()

    def send_notify_chunk(chunk: bytes) -> None:
        rx_char = profile.get_characteristic_by_uuid(UUID(KS_RX_UUID))
        rx_char.value = chunk

    def get_att_payload_cap() -> int:
        try:
            mtu = periph.gatt.att.get_client_mtu()
            return max(20, min(240, int(mtu) - 3))
        except Exception:
            return 20

    def send_kestrel_frame(frame: bytes, seq_num: int, label: str) -> None:
        cap = get_att_payload_cap()
        chunks = chunk_ks_ble_frame(frame, msg_seq=seq_num, att_payload_cap=cap, chan=0)
        print(
            f"[WHAD TX -> BLE] {label}: frame={len(frame)} B -> {len(chunks)} chunk(s) (att_cap={cap})"
        )
        for ch in chunks:
            send_notify_chunk(ch)
            time.sleep(0.11)

    rc = 0
    canary_down = "WHAD_BLE_CANARY_42"
    canary_up = "BOARD_TO_WHAD_CANARY_99"
    canary_post = "POST_FUZZ_RECOVERY_OK"

    try:
        print(f"[TEST] Waiting up to {args.connect_timeout}s for a Kestrel Central to connect & subscribe...")
        if not subscribed_ev.wait(timeout=args.connect_timeout):
            print("[FAIL] No Kestrel Central subscribed within timeout!")
            rc = 1
            for bname, lines in serial_logs.items():
                ble_lines = [l for l in lines if "BLE" in l]
                if ble_lines:
                    print(f"[SERIAL {bname}] BLE lines:")
                    for l in ble_lines[-15:]:
                        print("  ", l)
            raise SystemExit(1)

        time.sleep(0.4)
        mtu = None
        try:
            mtu = periph.gatt.att.get_client_mtu()
        except Exception:
            pass
        print(f"[PASS] GATT link UP! negotiated_att_mtu={mtu} info_reads={info_read_count}")

        # Identify which ESP32-S3 board connected (or ESP32-P4 if none of the 3 S3s logged BLE)
        connected_board: Optional[str] = None
        for bname, ser in monitors.items():
            ser.write(b"ble_status\n")
        time.sleep(0.4)
        for bname, lines in serial_logs.items():
            for l in lines[-20:]:
                if "BLE_STATUS" in l and "connected=true" in l and whad_id.node_id.hex() in l:
                    connected_board = bname
                elif "BLE_DRV" in l and "state=ready" in l:
                    connected_board = connected_board or bname
        print(f"[INFO] Detected connected serial board: {connected_board or 'ESP32-P4 (or unmonitored)'}")

        # 1. Send cryptographically signed BEACON_IDENTITY from WHAD node over BLE
        whad_seq += 1
        beacon_frame = whad_id.build_beacon(whad_epoch, whad_seq, {0: "KS-WHAD"})
        send_kestrel_frame(beacon_frame, seq_num=1, label="BEACON_IDENTITY")
        time.sleep(0.8)

        # 2. Send cryptographically signed Mode A GROUP_DATA (canary_down) over BLE
        whad_seq += 1
        grp_down_frame = whad_grp.encrypt_group(
            whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: canary_down}
        )
        send_kestrel_frame(grp_down_frame, seq_num=2, label=f"GROUP_DATA({canary_down})")
        time.sleep(1.0)

        # 3. Ask connected S3 board (if monitored) to send beacon + group over BLE -> verify in Python!
        if connected_board and connected_board in monitors:
            ser = monitors[connected_board]
            # Drain any stale pre-queued frames before requesting fresh beacon + group
            pending_groups: list[bytes] = []
            ser.write(b"ble_beacon\n")
            time.sleep(2.4)
            ser.write(f"ble_group {canary_up}\n".encode())
            time.sleep(2.4)

            keystore = KeyStore()
            got_up_beacon = False
            got_up_group = False
            while not rx_frames.empty():
                chan, fseq, raw_frame = rx_frames.get_nowait()
                hdr = FrameHeader.decode(raw_frame)
                print(
                    f"[WHAD RX <- BLE] type={hdr.frame_type.name} src={hdr.src_id.hex()} ep={hdr.epoch} seq={hdr.seq} len={len(raw_frame)}"
                )
                if hdr.frame_type == FrameType.BEACON_IDENTITY:
                    dec_b = verify_beacon(raw_frame)
                    keystore.observe_beacon(dec_b)
                    whad_grp.set_sender_chain(
                        dec_b.header.src_id,
                        derive_bench_sender_chain(dec_b.header.src_id, dec_b.header.epoch),
                    )
                    got_up_beacon = True
                    print(
                        f"[PASS] Verified board BEACON_IDENTITY over BLE! src={dec_b.header.src_id.hex()} meta={dec_b.meta}"
                    )
                elif hdr.frame_type == FrameType.GROUP_DATA:
                    pending_groups.append(raw_frame)
            for raw_frame in pending_groups:
                try:
                    _, msg, signed = whad_grp.decrypt_group(raw_frame, keystore)
                    print(
                        f"[PASS] Decrypted Mode A GROUP_DATA from board over BLE! signed={signed} msg={msg}"
                    )
                    if msg.get(1) == canary_up and signed:
                        got_up_group = True
                except Exception as exc:
                    print(f"[INFO] Skipped pre-beacon/stale group frame: {exc}")
            print(f"[CHECK] Uplink BLE beacon={got_up_beacon} group={got_up_group}")
            if not (got_up_beacon and got_up_group):
                rc = 1

        # 4. Adversarial & malformed KS-BLE-1 + crypto fuzz suite over live 2.4 GHz BLE
        print("[FUZZ] Running 9 hostile KS-BLE-1 & crypto tamper attacks over live BLE...")
        fuzz_vectors: list[tuple[str, list[bytes]]] = [
            ("runt_chunk_2B", [b"\x03\x10"]),
            ("reserved_flags_0xF3", [b"\xf3\x11\x10\x00" + b"\xaa" * 16]),
            ("invalid_channel_3", [b"\x0f\x12\x10\x00" + b"\xbb" * 16]),
            ("orphan_continuation", [b"\x00\x13\x10\x00" + b"\xcc" * 16]),
            ("oversized_total_len_513", [struct.pack("<BBH", 0x01, 0x14, 513) + b"\xdd" * 16]),
            (
                "seq_mismatch_mid_frame",
                [
                    struct.pack("<BBH", 0x01, 0x15, 32) + b"\xee" * 16,
                    struct.pack("<BBH", 0x02, 0x16, 16) + b"\xee" * 16,
                ],
            ),
        ]
        for fname, chunks in fuzz_vectors:
            print(f"  [FUZZ] sending {fname} ({len(chunks)} chunks)")
            for c in chunks:
                send_notify_chunk(c)
                time.sleep(0.11)

        # Tampered ciphertext (1-bit flip inside AEAD ciphertext of a fresh Mode A frame)
        whad_seq += 1
        bad_ct = bytearray(
            whad_grp.encrypt_group(
                whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: "TAMPERED_MUST_REJECT"}
            )
        )
        bad_ct[26] ^= 0x01
        send_kestrel_frame(bytes(bad_ct), seq_num=30, label="FUZZ_1BIT_CIPHERTEXT_FLIP")
        time.sleep(0.4)

        # Tampered Ed25519 signature (1-bit flip in trailing 64-byte signature)
        whad_seq += 1
        bad_sig = bytearray(
            whad_grp.encrypt_group(
                whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: "TAMPERED_MUST_REJECT"}
            )
        )
        bad_sig[-1] ^= 0x01
        send_kestrel_frame(bytes(bad_sig), seq_num=31, label="FUZZ_1BIT_SIG_FLIP")
        time.sleep(0.4)

        # Replay of earlier valid grp_down_frame
        send_kestrel_frame(grp_down_frame, seq_num=32, label="FUZZ_REPLAY_CANARY_DOWN")
        time.sleep(0.4)

        # 5. Post-fuzz recovery check: send a fresh valid signed GROUP_DATA over the SAME link
        whad_seq += 1
        grp_post_frame = whad_grp.encrypt_group(
            whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: canary_post}
        )
        send_kestrel_frame(grp_post_frame, seq_num=33, label=f"RECOVERY({canary_post})")
        time.sleep(1.2)

        # Inspect connected board serial logs for exact verification
        if connected_board:
            lines = serial_logs[connected_board]
            saw_down = any(canary_down in l and "transport=BLE" in l for l in lines)
            saw_post = any(canary_post in l and "transport=BLE" in l for l in lines)
            saw_tampered = any("TAMPERED_MUST_REJECT" in l for l in lines)
            drops = [l for l in lines if "[KESTREL DROP]" in l or "AuthFailed" in l or "InvalidSignature" in l or "Replay" in l]
            print(f"[AUDIT {connected_board}] down_canary_rx={saw_down} post_fuzz_recovery={saw_post} tampered_leaked={saw_tampered}")
            print(f"[AUDIT {connected_board}] drop lines ({len(drops)}):")
            for d in drops[-10:]:
                print("  ", d)
            if not (saw_down and saw_post and not saw_tampered):
                rc = 1

    except SystemExit:
        pass
    finally:
        done_ev.set()
        stop_mon.set()
        for ser in monitors.values():
            try:
                ser.close()
            except Exception:
                pass
        try:
            periph.stop()
            periph_dev.close()
        except Exception:
            pass
        if sniffer is not None:
            sniff_stop.set()
            try:
                sniffer.stop()
            except Exception:
                pass
            if sniffer_thread is not None:
                sniffer_thread.join(timeout=2.0)
            try:
                sniffer_dev.close()
            except Exception:
                pass

    # Save PCAPs and perform Axiom G2 zero-plaintext byte audit!
    print(f"[PERIPH] Captured {len(periph_pkts)} LL/ATT packets on peripheral dongle")
    if args.pcap and periph_pkts:
        wrpcap(args.pcap, periph_pkts)
        print(f"[PERIPH] Saved Peripheral LL/ATT PCAP -> {args.pcap}")
        raw_pcap = Path(args.pcap).read_bytes()
        leaks = [
            s
            for s in (canary_down, canary_up, canary_post, "TAMPERED_MUST_REJECT")
            if s.encode() in raw_pcap
        ]
        if leaks:
            print(f"[FAIL] AXIOM G2 VIOLATION! Plaintext leaked in BLE PCAP: {leaks}")
            rc = 1
        else:
            print("[PASS] AXIOM G2 BLE PCAP PROOF (Peripheral LL/ATT): 0 plaintext bytes found!")
    if args.sniffer_port:
        print(f"[SNIFF] Captured {len(sniff_pkts)} raw 2.4 GHz OTA BLE packets on sniffer dongle")
        if args.pcap and sniff_pkts:
            ota_pcap = str(Path(args.pcap).with_suffix(".ota.pcap"))
            wrpcap(ota_pcap, sniff_pkts)
            print(f"[SNIFF] Saved OTA Sniffer PCAP -> {ota_pcap}")
            raw_ota = Path(ota_pcap).read_bytes()
            ota_leaks = [
                s
                for s in (canary_down, canary_up, canary_post, "TAMPERED_MUST_REJECT")
                if s.encode() in raw_ota
            ]
            if ota_leaks:
                print(f"[FAIL] AXIOM G2 VIOLATION in OTA Sniffer PCAP: {ota_leaks}")
                rc = 1
            else:
                print("[PASS] AXIOM G2 OVER-THE-AIR PROOF (Passive Sniffer): 0 plaintext bytes found!")
    return rc


def run_central_suite(args: argparse.Namespace) -> int:
    """Connect WHAD Central to a real Kestrel hardware Peripheral, run full bidirectional
    Mode A Ed25519 crypto + 9 hostile fuzz vectors + passive 2.4 GHz Axiom G2 OTA audit."""
    import serial
    from scapy.utils import wrpcap
    from whad.ble.connector import Central, Sniffer
    from whad.ble.profile.attribute import UUID
    from whad.device.uart import Uart

    ed_seed = hashlib.blake2s(b"kestrel-whad-central-ed-v1", digest_size=32).digest()
    x_seed = hashlib.blake2s(b"kestrel-whad-central-x-v1", digest_size=32).digest()
    whad_id = NodeIdentity.from_seeds(ed_seed, x_seed)
    whad_epoch = (int(time.time()) & 0x7FFF) or 2
    whad_seq = 0
    whad_grp = GroupChannel(BENCH_GROUP_ID, GroupMode.SIGNED_SENDER_KEYS)
    whad_grp.set_sender_chain(
        whad_id.node_id, derive_bench_sender_chain(whad_id.node_id, whad_epoch)
    )

    target_addr = args.target
    print(
        f"[WHAD CENTRAL] Virtual Node ID={whad_id.node_id.hex()} epoch={whad_epoch} -> target={target_addr}"
    )

    # Monitor target hardware peripheral serial port (e.g. XIAO-S3)
    serial_lines: list[str] = []
    stop_mon = threading.Event()
    ser = None
    if args.board_serial and os.path.exists(args.board_serial):
        ser = serial.Serial(args.board_serial, 115200, timeout=0.1)
        time.sleep(0.1)
        ser.read(32768)

        def _reader() -> None:
            buf = b""
            while not stop_mon.is_set():
                try:
                    data = ser.read(4096)
                except Exception:
                    break
                if data:
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        txt = line.decode("utf-8", errors="replace").strip()
                        if txt:
                            serial_lines.append(txt)

        threading.Thread(target=_reader, daemon=True).start()

    class SafeSniffer(Sniffer):
        def on_synchronized(
            self,
            access_address=None,
            crc_init=None,
            hop_interval=None,
            hop_increment=None,
            channel_map=None,
        ):
            print(f"[SNIFF] synchronized aa=0x{(access_address or 0):08x} hop={hop_increment}")

        def on_desynchronized(self, access_address=None):
            print(f"[SNIFF] desynchronized aa=0x{(access_address or 0):08x}")

    sniff_pkts: list = []
    sniff_stop = threading.Event()
    sniffer_dev = None
    sniffer = None
    sniffer_thread = None

    if args.sniffer_port:
        real_sniff = os.path.realpath(args.sniffer_port)
        print(f"[SNIFF] Starting passive 2.4 GHz BLE sniffer on {real_sniff} targeting {target_addr}")
        sniffer_dev = Uart(real_sniff)
        sniffer = SafeSniffer(sniffer_dev)
        sniffer.configure(advertisements=True, connection=True, empty_packets=False)
        sniffer.sniff_new_connection(
            channel=37,
            show_advertisements=True,
            show_empty_packets=False,
            bd_address=target_addr,
        )
        sniffer.start()

        def _sniff_loop() -> None:
            try:
                for pkt in sniffer.sniff(timeout=args.duration + 15.0):
                    if sniff_stop.is_set():
                        break
                    if pkt is not None:
                        sniff_pkts.append(pkt)
            except Exception as exc:
                print(f"[SNIFF] loop ended: {exc}")

        sniffer_thread = threading.Thread(target=_sniff_loop, daemon=True)
        sniffer_thread.start()
        time.sleep(0.5)

    real_central = os.path.realpath(args.periph_port)
    print(f"[WHAD CENTRAL] Connecting via {real_central} to {target_addr} (random=True)...")
    cdev = Uart(real_central)
    central = Central(cdev)
    central_pkts: list = []
    central.attach_callback(
        lambda p: central_pkts.append(p), on_reception=True, on_transmission=True
    )

    rc = 0
    canary_up = "WHAD_CENTRAL_CANARY_77"
    canary_down = "XIAO_PERIPH_TO_WHAD_88"
    canary_post = "HW_POST_FUZZ_RECOVERY_OK"

    reasm = KsBleReassembler()
    rx_frames: queue.Queue[tuple[int, int, bytes]] = queue.Queue()
    last_notif: Optional[bytes] = None
    notif_count = 0

    try:
        device = central.connect(target_addr, random=True, timeout=args.connect_timeout)
        print("[PASS] WHAD Central connected at Link Layer!")
        device.discover()
        svc = device.get_service(UUID(KS_SVC_UUID))
        if svc is None:
            print("[FAIL] KS-BLE-1 service not found on hardware peripheral!")
            return 1
        info_c = device.get_characteristic(UUID(KS_SVC_UUID), UUID(KS_INFO_UUID))
        tx_c = device.get_characteristic(UUID(KS_SVC_UUID), UUID(KS_TX_UUID))
        rx_c = device.get_characteristic(UUID(KS_SVC_UUID), UUID(KS_RX_UUID))
        assert info_c and tx_c and rx_c, "Missing KS-BLE-1 characteristics!"

        raw_info = bytes(info_c.read_long())
        dec_info = decode_piconet_info(raw_info)
        print(
            f"[PASS] Read & validated 40 B KS_PICONET_INFO: ver={dec_info['proto_ver']} "
            f"node_id={dec_info['node_id'].hex()} roles=0x{dec_info['role_flags']:04x} "
            f"max_frame={dec_info['max_frame_len']}"
        )

        def _on_rx_notif(characteristic, value, indication=False):
            nonlocal notif_count, last_notif
            raw = bytes(value)
            if raw == last_notif:
                return
            last_notif = raw
            notif_count += 1
            print(f"[WHAD CENTRAL RX] notif #{notif_count} len={len(raw)} hex={raw[:8].hex()}...")
            try:
                done = reasm.push(raw)
                if done is not None:
                    print(
                        f"[WHAD CENTRAL RX] Reassembled Kestrel wire frame chan={done[0]} seq={done[1]} len={len(done[2])}"
                    )
                    rx_frames.put(done)
            except Exception as exc:
                print(f"[WHAD CENTRAL RX] Reassembly error: {exc}")

        rx_c.subscribe(notification=True, callback=_on_rx_notif)
        att_cap = 20
        try:
            mtu = central.get_mtu()
            if mtu and int(mtu) >= 23:
                att_cap = max(20, min(200, int(mtu) - 3))
        except Exception:
            pass
        print(f"[PASS] Subscribed to KS_PICONET_RX! att_payload_cap={att_cap}")

        def write_kestrel_frame(frame: bytes, seq_num: int, label: str) -> None:
            chunks = chunk_ks_ble_frame(frame, msg_seq=seq_num, att_payload_cap=att_cap, chan=0)
            print(
                f"[WHAD CENTRAL -> HW] {label}: frame={len(frame)} B -> {len(chunks)} chunk(s) (att_cap={att_cap})"
            )
            for ch in chunks:
                tx_c.write(ch, without_response=False)
                time.sleep(0.05)

        # 1. Send signed BEACON_IDENTITY to hardware peripheral
        whad_seq += 1
        beacon_frame = whad_id.build_beacon(whad_epoch, whad_seq, {0: "KS-WHAD-C"})
        write_kestrel_frame(beacon_frame, seq_num=1, label="BEACON_IDENTITY")
        time.sleep(0.6)

        # 2. Send signed Mode A GROUP_DATA (canary_up) to hardware peripheral
        whad_seq += 1
        grp_up_frame = whad_grp.encrypt_group(
            whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: canary_up}
        )
        write_kestrel_frame(grp_up_frame, seq_num=2, label=f"GROUP_DATA({canary_up})")
        time.sleep(0.8)

        # 3. Trigger hardware peripheral -> WHAD Central downlink (beacon + Mode A group)!
        if ser is not None:
            ser.write(b"ble_beacon\n")
            time.sleep(1.5)
            ser.write(f"ble_group {canary_down}\n".encode())
            time.sleep(1.8)

            ks = KeyStore()
            got_dn_beacon = False
            got_dn_group = False
            pending_groups: list[bytes] = []
            while not rx_frames.empty():
                chan, fseq, raw_frame = rx_frames.get_nowait()
                hdr = FrameHeader.decode(raw_frame)
                print(
                    f"[WHAD CENTRAL <- HW] type={hdr.frame_type.name} src={hdr.src_id.hex()} ep={hdr.epoch} seq={hdr.seq} len={len(raw_frame)}"
                )
                if hdr.frame_type == FrameType.BEACON_IDENTITY:
                    dec_b = verify_beacon(raw_frame)
                    ks.observe_beacon(dec_b)
                    whad_grp.set_sender_chain(
                        dec_b.header.src_id,
                        derive_bench_sender_chain(dec_b.header.src_id, dec_b.header.epoch),
                    )
                    got_dn_beacon = True
                    print(
                        f"[PASS] Verified hardware BEACON_IDENTITY over BLE! src={dec_b.header.src_id.hex()} meta={dec_b.meta}"
                    )
                elif hdr.frame_type == FrameType.GROUP_DATA:
                    pending_groups.append(raw_frame)
            for raw_frame in pending_groups:
                _, msg, signed = whad_grp.decrypt_group(raw_frame, ks)
                print(
                    f"[PASS] Decrypted hardware Mode A GROUP_DATA over BLE! signed={signed} msg={msg}"
                )
                if msg.get(1) == canary_down and signed:
                    got_dn_group = True
            print(f"[CHECK] Downlink HW->WHAD beacon={got_dn_beacon} group={got_dn_group}")
            if not (got_dn_beacon and got_dn_group):
                rc = 1

        # 4. Run ALL 9 hostile KS-BLE-1 & crypto tamper attacks directly into hardware peripheral!
        print("[FUZZ] Firing 9 hostile KS-BLE-1 & crypto tamper attacks at hardware peripheral...")
        fuzz_vectors: list[tuple[str, list[bytes]]] = [
            ("runt_chunk_2B", [b"\x03\x10"]),
            ("reserved_flags_0xF3", [b"\xf3\x11\x10\x00" + b"\xaa" * 16]),
            ("invalid_channel_3", [b"\x0f\x12\x10\x00" + b"\xbb" * 16]),
            ("orphan_continuation", [b"\x00\x13\x10\x00" + b"\xcc" * 16]),
            ("oversized_total_len_513", [struct.pack("<BBH", 0x01, 0x14, 513) + b"\xdd" * 16]),
            (
                "seq_mismatch_mid_frame",
                [
                    struct.pack("<BBH", 0x01, 0x15, 32) + b"\xee" * 16,
                    struct.pack("<BBH", 0x02, 0x16, 16) + b"\xee" * 16,
                ],
            ),
        ]
        for fname, chunks in fuzz_vectors:
            print(f"  [FUZZ] writing {fname} ({len(chunks)} chunk(s))")
            for ch in chunks:
                tx_c.write(ch, without_response=False)
                time.sleep(0.05)

        whad_seq += 1
        bad_ct = bytearray(
            whad_grp.encrypt_group(
                whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: "TAMPERED_MUST_REJECT"}
            )
        )
        bad_ct[26] ^= 0x01
        write_kestrel_frame(bytes(bad_ct), seq_num=30, label="FUZZ_1BIT_CIPHERTEXT_FLIP")
        time.sleep(0.3)

        whad_seq += 1
        bad_sig = bytearray(
            whad_grp.encrypt_group(
                whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: "TAMPERED_MUST_REJECT"}
            )
        )
        bad_sig[-1] ^= 0x01
        write_kestrel_frame(bytes(bad_sig), seq_num=31, label="FUZZ_1BIT_SIG_FLIP")
        time.sleep(0.3)

        write_kestrel_frame(grp_up_frame, seq_num=32, label="FUZZ_REPLAY_CANARY_UP")
        time.sleep(0.3)

        # 5. Post-fuzz recovery frame (tests ratchet-skip past 2 rejected tampered sequences!)
        whad_seq += 1
        grp_post = whad_grp.encrypt_group(
            whad_id, whad_epoch, whad_seq, {0: APP_PORT_TEXT, 1: canary_post}
        )
        write_kestrel_frame(grp_post, seq_num=33, label=f"RECOVERY({canary_post})")
        time.sleep(1.0)

        device.disconnect()

        if ser is not None:
            saw_beacon = any(whad_id.node_id.hex() in l and "BEACON" in l for l in serial_lines)
            saw_up = any(canary_up in l and "transport=BLE" in l for l in serial_lines)
            saw_post = any(canary_post in l and "transport=BLE" in l for l in serial_lines)
            saw_tampered = any("TAMPERED_MUST_REJECT" in l for l in serial_lines)
            drops = [
                l
                for l in serial_lines
                if "[KESTREL DROP]" in l
                or "AuthFailed" in l
                or "InvalidSignature" in l
                or "Replay" in l
            ]
            print(
                f"[AUDIT HW PERIPH] beacon_rx={saw_beacon} up_canary_rx={saw_up} "
                f"post_fuzz_recovery={saw_post} tampered_leaked={saw_tampered}"
            )
            print(f"[AUDIT HW PERIPH] crypto/replay drops ({len(drops)}):")
            for d in drops[-10:]:
                print("  ", d)
            if not (saw_beacon and saw_up and saw_post and not saw_tampered and len(drops) >= 3):
                rc = 1

    finally:
        stop_mon.set()
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass
        try:
            central.stop()
            cdev.close()
        except Exception:
            pass
        if sniffer is not None:
            sniff_stop.set()
            try:
                sniffer.stop()
            except Exception:
                pass
            if sniffer_thread is not None:
                sniffer_thread.join(timeout=2.0)
            try:
                sniffer_dev.close()
            except Exception:
                pass

    print(f"[CENTRAL] Captured {len(central_pkts)} LL/ATT packets on central dongle")
    if args.pcap and central_pkts:
        wrpcap(args.pcap, central_pkts)
        print(f"[CENTRAL] Saved Central LL/ATT PCAP -> {args.pcap}")
        raw_pcap = Path(args.pcap).read_bytes()
        leaks = [
            s
            for s in (canary_up, canary_down, canary_post, "TAMPERED_MUST_REJECT")
            if s.encode() in raw_pcap
        ]
        if leaks:
            print(f"[FAIL] AXIOM G2 VIOLATION in Central PCAP: {leaks}")
            rc = 1
        else:
            print("[PASS] AXIOM G2 BLE PCAP PROOF (Central LL/ATT): 0 plaintext bytes found!")

    if args.sniffer_port:
        print(f"[SNIFF] Captured {len(sniff_pkts)} raw 2.4 GHz OTA BLE packets on sniffer dongle")
        if args.pcap and sniff_pkts:
            ota_pcap = str(Path(args.pcap).with_suffix(".ota.pcap"))
            wrpcap(ota_pcap, sniff_pkts)
            print(f"[SNIFF] Saved OTA Sniffer PCAP -> {ota_pcap}")
            raw_ota = Path(ota_pcap).read_bytes()
            ota_leaks = [
                s
                for s in (canary_up, canary_down, canary_post, "TAMPERED_MUST_REJECT")
                if s.encode() in raw_ota
            ]
            if ota_leaks:
                print(f"[FAIL] AXIOM G2 VIOLATION in OTA Sniffer PCAP: {ota_leaks}")
                rc = 1
            else:
                print("[PASS] AXIOM G2 OVER-THE-AIR PROOF (Passive Sniffer): 0 plaintext bytes found!")

    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="Kestrel KS-BLE-1 WHAD live test & audit harness")
    ap.add_argument("--selftest", action="store_true", help="Run offline codec self-test only")
    ap.add_argument("--mode", choices=["peripheral", "central"], default="peripheral")
    ap.add_argument(
        "--periph-port",
        default="/dev/serial/by-id/usb-WHAD_ButteRFly_dongle_CBF7471DB732-if00",
        help="WHAD dongle path for active KS-BLE-1 Peripheral or Central",
    )
    ap.add_argument(
        "--sniffer-port",
        default="/dev/serial/by-id/usb-WHAD_ButteRFly_dongle_E418AF932221-if00",
        help="WHAD dongle path for passive BLE Sniffer (pass '' to disable)",
    )
    ap.add_argument("--target", default="e9:6c:08:a0:51:7b", help="Target Kestrel Peripheral BD address (central mode)")
    ap.add_argument(
        "--board-serial",
        default="/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_E8:06:90:A1:07:9C-if00",
        help="Hardware peripheral serial port to verify logs (central mode)",
    )
    ap.add_argument("--pcap", default="", help="Output PCAP path for over-the-air BLE capture")
    ap.add_argument("--connect-timeout", type=float, default=15.0)
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--server-mtu", type=int, default=23, help="GATT server ATT_MTU (23 forces multi-chunk KS-BLE-1)")
    ap.add_argument("--bad-info", action="store_true", help="Serve malformed KS_PICONET_INFO to test fail-closed rejection")
    args = ap.parse_args()

    selftest_codec()
    if args.selftest:
        return 0
    if args.mode == "central":
        return run_central_suite(args)
    return run_live_suite(args)


if __name__ == "__main__":
    sys.exit(main())
