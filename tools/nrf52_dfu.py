#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Self-contained Nordic Legacy Serial DFU flasher & UF2 generator for LilyGO T-Echo / T-Echo Lite.

Speaks the Adafruit nRF52 Bootloader SLIP HCI Serial DFU protocol directly over
USB-CDC ACM (no external nrfutil / mass-storage mount required), and can also
emit Microsoft UF2 images (`family 0xADA52840`, base `0x00026000`).
"""

import argparse
import os
import struct
import subprocess
import sys
import time

import serial

DFU_INIT_PACKET = 1
DFU_START_PACKET = 3
DFU_DATA_PACKET = 4
DFU_STOP_DATA_PACKET = 5
DFU_UPDATE_MODE_APP = 4

HCI_PACKET_TYPE = 14
DATA_INTEGRITY_CHECK_PRESENT = 1
RELIABLE_PACKET = 1
DFU_PACKET_MAX_SIZE = 512
FLASH_PAGE_SIZE = 4096
# KENC encrypted NVS partition starts at 0x000E8000 on nRF52840 (app base 0x00026000).
KENC_FLASH_BASE = 0x000E8000
APP_DEFAULT_BASE = 0x00026000
MAX_APP_BYTES = KENC_FLASH_BASE - APP_DEFAULT_BASE  # 794,624 bytes (0xC2000)

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID = 0x00002000
NRF52840_FAMILY_ID = 0xADA52840


def calc_crc16(data: bytes, crc: int = 0xFFFF) -> int:
    for b in data:
        crc = ((crc >> 8) & 0x00FF) | ((crc << 8) & 0xFF00)
        crc ^= b
        crc ^= (crc & 0x00FF) >> 4
        crc ^= (crc << 8) << 4
        crc ^= ((crc & 0x00FF) << 4) << 1
        crc &= 0xFFFF
    return crc


def slip_encode(raw: bytes) -> bytes:
    out = bytearray([0xC0])
    for b in raw:
        if b == 0xC0:
            out.extend((0xDB, 0xDC))
        elif b == 0xDB:
            out.extend((0xDB, 0xDD))
        else:
            out.append(b)
    out.append(0xC0)
    return bytes(out)


def slip_decode(raw: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0xDB and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == 0xDC:
                out.append(0xC0)
            elif nxt == 0xDD:
                out.append(0xDB)
            else:
                raise RuntimeError(f"invalid SLIP escape 0xDB 0x{nxt:02x}")
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


class SerialDfu:
    def __init__(self, port: str, baud: int = 115200, touch: bool = False):
        self.seq = 0
        if touch:
            print(f"[dfu] 1200-baud touch on {port}...")
            s = serial.Serial(port, 1200)
            time.sleep(0.1)
            s.close()
            time.sleep(2.0)
        self.ser = serial.Serial(port, baud, timeout=1.0, write_timeout=5.0)
        time.sleep(0.15)
        self.ser.reset_input_buffer()

    def close(self) -> None:
        self.ser.close()

    def _build_hci(self, payload: bytes) -> bytes:
        self.seq = (self.seq + 1) % 8
        n = len(payload)
        b0 = (
            self.seq
            | (((self.seq + 1) % 8) << 3)
            | (DATA_INTEGRITY_CHECK_PRESENT << 6)
            | (RELIABLE_PACKET << 7)
        )
        b1 = HCI_PACKET_TYPE | ((n & 0x0F) << 4)
        b2 = (n >> 4) & 0xFF
        b3 = (~(b0 + b1 + b2) + 1) & 0xFF
        body = bytes([b0, b1, b2, b3]) + payload
        crc = calc_crc16(body)
        return slip_encode(body + struct.pack("<H", crc))

    def _read_ack(self, timeout_s: float = 2.0) -> int:
        buf = bytearray()
        t0 = time.monotonic()
        in_frame = False
        while True:
            b = self.ser.read(1)
            if b:
                val = b[0]
                if val == 0xC0:
                    if in_frame and len(buf) > 0:
                        frame = slip_decode(bytes(buf))
                        if len(frame) < 4:
                            buf.clear()
                            in_frame = False
                            continue
                        if ((frame[0] + frame[1] + frame[2] + frame[3]) & 0xFF) != 0:
                            buf.clear()
                            in_frame = False
                            continue
                        dip = (frame[0] >> 6) & 0x01
                        if dip:
                            if len(frame) < 6:
                                buf.clear()
                                in_frame = False
                                continue
                            expected_crc = struct.unpack("<H", frame[-2:])[0]
                            if calc_crc16(frame[:-2]) != expected_crc:
                                buf.clear()
                                in_frame = False
                                continue
                        return (frame[0] >> 3) & 0x07
                    buf.clear()
                    in_frame = True
                elif in_frame:
                    buf.append(val)
            elif time.monotonic() - t0 > timeout_s:
                raise TimeoutError(f"DFU ACK timeout (got {bytes(buf).hex()})")

    def _write_paced(self, pkt: bytes) -> None:
        # Pace writes in 256-byte chunks so Adafruit TinyUSB's CDC RX FIFO never overflows
        # during NVMC flash programming.
        for off in range(0, len(pkt), 256):
            self.ser.write(pkt[off : off + 256])
            self.ser.flush()
            if off + 256 < len(pkt):
                time.sleep(0.002)

    def send_packet(self, payload: bytes, ack_timeout: float = 2.0, allow_resync: bool = False) -> int:
        for attempt in range(4):
            pkt = self._build_hci(payload)
            expected_ack = (self.seq + 1) % 8
            self._write_paced(pkt)
            try:
                ack = self._read_ack(timeout_s=ack_timeout)
                if ack == expected_ack:
                    return ack
                if ack == self.seq:
                    # Bootloader NACK / busy: retransmit same sequence number after brief pause.
                    self.seq = (self.seq - 1) % 8
                    time.sleep(0.05)
                    continue
                if allow_resync:
                    # Bootloader already advanced rx_seq from an earlier interrupted session;
                    # sync to its expected sequence number and retransmit once.
                    self.seq = (ack - 1) % 8
                    continue
                raise RuntimeError(
                    f"DFU out-of-sync ACK: expected {expected_ack}, got {ack}"
                )
            except TimeoutError:
                # Re-send the same sequence number on timeout.
                self.seq = (self.seq - 1) % 8
                if attempt == 3:
                    raise
                time.sleep(0.05)
        raise RuntimeError("DFU packet retry limit reached")

    def flash_app(self, app_bin: bytes) -> None:
        size = len(app_bin)
        if size == 0:
            raise ValueError("refusing to flash empty firmware image")
        if size > MAX_APP_BYTES:
            raise ValueError(
                f"firmware image ({size} bytes) exceeds nRF52840 app partition limit "
                f"({MAX_APP_BYTES} bytes before KENC storage at 0x{KENC_FLASH_BASE:08x})"
            )
        fw_crc = calc_crc16(app_bin)
        print(f"[dfu] flashing {size} bytes (crc16=0x{fw_crc:04x})...")

        # 1. Start DFU (APP mode = 4, sd=0, bl=0, app=size)
        start_pkt = struct.pack("<IIIII", DFU_START_PACKET, DFU_UPDATE_MODE_APP, 0, 0, size)
        self.send_packet(start_pkt, ack_timeout=5.0, allow_resync=True)
        erase_wait = max(0.6, ((size // FLASH_PAGE_SIZE) + 1) * 0.040)
        print(f"[dfu] start accepted; waiting {erase_wait:.2f}s for flash erase...")
        time.sleep(erase_wait)

        # 2. Init packet: Adafruit nRF52 Bootloader requires dev_type=0x0052 (ADAFRUIT_DEVICE_TYPE)
        init_body = struct.pack("<HHIHHH", 0x0052, 52840, 0xFFFFFFFF, 1, 0xFFFE, fw_crc)
        init_pkt = struct.pack("<I", DFU_INIT_PACKET) + init_body + b"\x00\x00"
        self.send_packet(init_pkt, ack_timeout=3.0)
        print("[dfu] init packet accepted; streaming firmware...")

        # 3. Data packets (512-byte chunks)
        total_chunks = (size + DFU_PACKET_MAX_SIZE - 1) // DFU_PACKET_MAX_SIZE
        for idx in range(total_chunks):
            off = idx * DFU_PACKET_MAX_SIZE
            chunk = app_bin[off : off + DFU_PACKET_MAX_SIZE]
            self.send_packet(struct.pack("<I", DFU_DATA_PACKET) + chunk, ack_timeout=3.0)
            # Pause briefly after every 8th 512-byte chunk (4 KiB NVMC page boundary) so
            # flash programming completes before the next SLIP burst arrives.
            if (idx + 1) % 8 == 0:
                time.sleep(0.045)
            if (idx + 1) % 64 == 0 or idx + 1 == total_chunks:
                pct = ((idx + 1) * 100) // total_chunks
                print(f"[dfu] {pct:3d}% ({idx + 1}/{total_chunks} chunks)", flush=True)

        time.sleep(0.25)

        # 4. Stop data -> validate & reboot into application
        self.send_packet(struct.pack("<I", DFU_STOP_DATA_PACKET), ack_timeout=5.0)
        print("[dfu] stop packet accepted! Device activating & rebooting...")


def write_uf2(app_bin: bytes, out_path: str, base_addr: int = 0x00026000) -> None:
    if len(app_bin) == 0:
        raise ValueError("refusing to write empty UF2 image")
    if base_addr + len(app_bin) > KENC_FLASH_BASE:
        raise ValueError(
            f"UF2 image end (0x{base_addr + len(app_bin):08x}) overlaps KENC flash "
            f"at 0x{KENC_FLASH_BASE:08x}"
        )
    blocks = (len(app_bin) + 255) // 256
    with open(out_path, "wb") as f:
        for i in range(blocks):
            chunk = app_bin[i * 256 : (i + 1) * 256]
            hdr = struct.pack(
                "<IIIIIIII",
                UF2_MAGIC_START0,
                UF2_MAGIC_START1,
                UF2_FLAG_FAMILY_ID,
                base_addr + i * 256,
                len(chunk),
                i,
                blocks,
                NRF52840_FAMILY_ID,
            )
            f.write(hdr + chunk + b"\x00" * (476 - len(chunk)) + struct.pack("<I", UF2_MAGIC_END))
    print(f"[uf2] wrote {out_path} ({blocks} blocks, base=0x{base_addr:08x})")


def elf_to_bin(elf_path: str) -> bytes:
    bin_path = elf_path + ".bin"
    subprocess.check_call(["llvm-objcopy", "-O", "binary", elf_path, bin_path])
    with open(bin_path, "rb") as f:
        return f.read()


def main() -> int:
    ap = argparse.ArgumentParser(description="nRF52840 Adafruit Serial DFU flasher & UF2 generator")
    ap.add_argument("input", help="Input ELF or .bin firmware file")
    ap.add_argument("--port", help="Serial DFU port (e.g. /dev/ttyACM3)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--touch", action="store_true", help="Send 1200-baud touch to enter DFU first")
    ap.add_argument("--uf2", help="Optional path to also write a UF2 image")
    ap.add_argument(
        "--flash-uf2",
        help="Optional mounted UF2 bootloader directory (e.g. /run/media/$USER/TECHOBOOT) to flash via UF2 copy",
    )
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x00026000)
    args = ap.parse_args()

    with open(args.input, "rb") as f:
        magic = f.read(4)
    app_bin = elf_to_bin(args.input) if magic == b"\x7fELF" else open(args.input, "rb").read()

    if args.uf2:
        write_uf2(app_bin, args.uf2, base_addr=args.base)

    if args.flash_uf2:
        import os

        if not os.path.isdir(args.flash_uf2):
            raise FileNotFoundError(f"UF2 mount directory not found: {args.flash_uf2}")
        dst = os.path.join(args.flash_uf2, "kestrel.uf2")
        write_uf2(app_bin, dst, base_addr=args.base)
        with open(dst, "rb") as f:
            os.fsync(f.fileno())
        print(f"[uf2] flashed {dst} cleanly; waiting for bootloader reboot...")

    if args.port:
        dfu = SerialDfu(args.port, baud=args.baud, touch=args.touch)
        try:
            dfu.flash_app(app_bin)
        finally:
            dfu.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
