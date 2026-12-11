#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Self-contained Nordic Legacy Serial DFU flasher & UF2 generator for LilyGO T-Echo / T-Echo Lite.

Speaks the Adafruit nRF52 Bootloader SLIP HCI Serial DFU protocol directly over
USB-CDC ACM (no external nrfutil / mass-storage mount required), and can also
emit Microsoft UF2 images (`family 0xADA52840`, base `0x00026000`).
"""

import argparse
import errno
import os
import struct
import subprocess
import sys
import time

try:
    import serial
except ImportError:
    serial = None  # Only required for --port Serial DFU; --uf2 / --flash-uf2 use stdlib only.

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
UF2_MAGIC_BYTES = struct.pack("<I", UF2_MAGIC_START0)

EXIT_SYNC_UNCONFIRMED = 3

SERIAL_RECOVERY_HINT = (
    "If transfer stopped mid-flash, the application region may have been erased. "
    "On a STOP/write timeout the board may still have activated the image — check for the "
    "application banner over USB-CDC first. If the bootloader stays mid-transfer, a first re-run "
    "is expected to fail and restart the bootloader; a second re-run then flashes cleanly. "
    "On Linux desktops, enter Serial DFU with `dfu_serial` (or flash via `--flash-uf2` when "
    "the UF2 drive is mounted)."
)


class Uf2SyncUnconfirmedError(RuntimeError):
    """Raised when `os.fsync` returns EIO/ENXIO/ENODEV during `--flash-uf2`."""

    def __init__(self, blocks: int, exc: OSError):
        super().__init__(
            f"post-write sync returned errno={exc.errno} ({exc.strerror}); "
            "transfer is UNCONFIRMED (bootloader may have auto-rebooted or copy was cut short)"
        )
        self.blocks = blocks
        self.errno = exc.errno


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


def validate_app_bin(app_bin: bytes) -> bytes:
    """Validate raw firmware binary before touching the port or generating UF2."""
    if len(app_bin) == 0:
        raise ValueError("refusing to flash empty firmware image")
    if app_bin[:4] == UF2_MAGIC_BYTES:
        raise ValueError("input file is already a UF2 image; pass a raw .bin or ELF file")
    if len(app_bin) % 4 != 0:
        app_bin = app_bin + b"\xff" * (4 - (len(app_bin) % 4))
    if len(app_bin) > MAX_APP_BYTES:
        raise ValueError(
            f"firmware image ({len(app_bin)} bytes) exceeds nRF52840 app partition limit "
            f"({MAX_APP_BYTES} bytes before KENC storage at 0x{KENC_FLASH_BASE:08x})"
        )
    return app_bin


class SerialDfu:
    def __init__(self, port: str, baud: int = 115200, touch: bool = False):
        if serial is None:
            raise RuntimeError("pyserial is required for --port Serial DFU (`pip install pyserial`)")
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
        # Pace writes in 256-byte chunks guarded by pyserial's bounded write_timeout
        # (avoiding unbounded per-chunk termios.tcdrain calls in ser.flush()).
        for off in range(0, len(pkt), 256):
            self.ser.write(pkt[off : off + 256])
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
        app_bin = validate_app_bin(app_bin)
        size = len(app_bin)
        fw_crc = calc_crc16(app_bin)
        print(f"[dfu] flashing {size} bytes (crc16=0x{fw_crc:04x})...")

        # 1. Start DFU (APP mode = 4, sd=0, bl=0, app=size)
        # Nordic nRF52840 NVMC Product Specification: t_ERASEPAGE max = 89.5 ms -> wait 90 ms/page.
        start_pkt = struct.pack("<IIIII", DFU_START_PACKET, DFU_UPDATE_MODE_APP, 0, 0, size)
        try:
            self.send_packet(start_pkt, ack_timeout=5.0, allow_resync=True)
        except serial.SerialTimeoutException as exc:
            raise RuntimeError(f"USB-CDC write timeout on DFU start packet: {exc}") from exc
        pages = (size + FLASH_PAGE_SIZE - 1) // FLASH_PAGE_SIZE
        erase_wait = max(0.6, pages * 0.090)
        print(f"[dfu] start accepted; waiting {erase_wait:.2f}s for {pages}-page NVMC erase...")
        time.sleep(erase_wait)

        # 2. Init packet: Adafruit nRF52 Bootloader requires dev_type=0x0052 (ADAFRUIT_DEVICE_TYPE)
        init_body = struct.pack("<HHIHHH", 0x0052, 52840, 0xFFFFFFFF, 1, 0xFFFE, fw_crc)
        init_pkt = struct.pack("<I", DFU_INIT_PACKET) + init_body + b"\x00\x00"
        try:
            self.send_packet(init_pkt, ack_timeout=3.0)
        except serial.SerialTimeoutException as exc:
            raise RuntimeError(f"USB-CDC write timeout on DFU init packet: {exc}") from exc
        print("[dfu] init packet accepted; streaming firmware...")

        # 3. Data packets (512-byte chunks)
        # Nordic nRF52840 NVMC Product Specification: t_WRITE = 41 us/word -> 1024 words/page = ~42 ms
        # plus page-cache flush overhead -> pause 105 ms at idx % 8 == 0 (idx > 0), when the
        # bootloader flushes cached page N upon receiving the first packet of page N+1 (KC-119).
        total_chunks = (size + DFU_PACKET_MAX_SIZE - 1) // DFU_PACKET_MAX_SIZE
        for idx in range(total_chunks):
            off = idx * DFU_PACKET_MAX_SIZE
            chunk = app_bin[off : off + DFU_PACKET_MAX_SIZE]
            try:
                self.send_packet(struct.pack("<I", DFU_DATA_PACKET) + chunk, ack_timeout=3.0)
            except serial.SerialTimeoutException as exc:
                pct = (idx * 100) // total_chunks
                raise RuntimeError(
                    f"USB-CDC write timeout at chunk {idx}/{total_chunks} ({pct}%): {exc}"
                ) from exc
            if idx > 0 and idx % 8 == 0:
                time.sleep(0.105)
            if (idx + 1) % 64 == 0 or idx + 1 == total_chunks:
                pct = ((idx + 1) * 100) // total_chunks
                print(f"[dfu] {pct:3d}% ({idx + 1}/{total_chunks} chunks)", flush=True)

        time.sleep(0.25)

        # 4. Stop data -> transport ACK only; verify application boot over USB-CDC afterward.
        try:
            self.send_packet(struct.pack("<I", DFU_STOP_DATA_PACKET), ack_timeout=5.0)
        except serial.SerialTimeoutException as exc:
            raise RuntimeError(
                f"USB-CDC write timeout on DFU stop packet: {exc} "
                "(the board may still have accepted the image; check the application banner "
                "over USB-CDC before re-flashing)"
            ) from exc
        print("[dfu] stop packet transport ACK received; verify application boot over USB-CDC.")


def write_uf2(
    app_bin: bytes,
    out_path: str,
    base_addr: int = APP_DEFAULT_BASE,
    allow_low_base: bool = False,
    expect_reboot_eio: bool = False,
) -> int:
    if len(app_bin) == 0:
        raise ValueError("refusing to write empty UF2 image")
    if app_bin[:4] == UF2_MAGIC_BYTES:
        raise ValueError("input file is already a UF2 image; pass a raw .bin or ELF file")
    if base_addr % 256 != 0:
        raise ValueError(f"UF2 base address 0x{base_addr:08x} must be 256-byte aligned")
    if not allow_low_base and base_addr < APP_DEFAULT_BASE:
        raise ValueError(
            f"UF2 base address 0x{base_addr:08x} is below SoftDevice app base "
            f"0x{APP_DEFAULT_BASE:08x} (pass --allow-low-base to override)"
        )
    # KC-118: Adafruit nRF52 UF2 bootloaders require payloadSize == 256 on EVERY block
    # (shorter final blocks are silently ignored as non-UF2, leaving the last page unwritten).
    blocks = (len(app_bin) + 255) // 256
    padded_end = base_addr + blocks * 256
    if padded_end > KENC_FLASH_BASE:
        raise ValueError(
            f"UF2 padded image end (0x{padded_end:08x}) overlaps KENC flash "
            f"at 0x{KENC_FLASH_BASE:08x}"
        )
    sync_unconfirmed_exc = None
    with open(out_path, "wb") as f:
        for i in range(blocks):
            raw_chunk = app_bin[i * 256 : (i + 1) * 256]
            chunk = raw_chunk + b"\xff" * (256 - len(raw_chunk))
            hdr = struct.pack(
                "<IIIIIIII",
                UF2_MAGIC_START0,
                UF2_MAGIC_START1,
                UF2_FLAG_FAMILY_ID,
                base_addr + i * 256,
                256,
                i,
                blocks,
                NRF52840_FAMILY_ID,
            )
            f.write(hdr + chunk + b"\x00" * (476 - 256) + struct.pack("<I", UF2_MAGIC_END))
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError as exc:
            # Scope EIO/ENXIO/ENODEV handling strictly to `os.fsync()` on `--flash-uf2` (never
            # `f.write`/`f.flush` or plain `--uf2`), and surface it as a distinct non-zero
            # `Uf2SyncUnconfirmedError` so callers never mistake an unconfirmed sync for exit 0.
            if not expect_reboot_eio or exc.errno not in (errno.EIO, errno.ENXIO, errno.ENODEV):
                raise
            sync_unconfirmed_exc = exc
    if sync_unconfirmed_exc is not None:
        raise Uf2SyncUnconfirmedError(blocks, sync_unconfirmed_exc)
    print(f"[uf2] wrote {out_path} ({blocks} x 256B blocks, base=0x{base_addr:08x})")
    return blocks


def read_uf2_drive_info(mount_dir: str) -> dict:
    if not os.path.isdir(mount_dir):
        raise FileNotFoundError(f"UF2 mount directory not found: {mount_dir}")
    info_path = os.path.join(mount_dir, "INFO_UF2.TXT")
    if not os.path.isfile(info_path):
        raise RuntimeError(
            f"refusing to copy UF2 into '{mount_dir}': INFO_UF2.TXT not found "
            "(not a mounted UF2 bootloader drive)"
        )
    info = {}
    with open(info_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                info[k.strip()] = v.strip()
    if not info.get("Model") and not info.get("Board-ID"):
        raise RuntimeError(
            f"refusing to copy UF2 into '{mount_dir}': INFO_UF2.TXT missing Model and Board-ID"
        )
    return info


def elf_to_bin(elf_path: str) -> bytes:
    bin_path = elf_path + ".bin"
    subprocess.check_call(["llvm-objcopy", "-O", "binary", elf_path, bin_path])
    with open(bin_path, "rb") as f:
        return f.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="nRF52840 Adafruit Serial DFU flasher & UF2 generator",
        epilog=(
            "Exit codes: 0 = completed cleanly (verify application boot over USB-CDC); "
            "1 = error; 2 = invalid CLI arguments; 3 = --flash-uf2 post-write fsync returned "
            "EIO/ENXIO/ENODEV (UNCONFIRMED: bootloader may have auto-rebooted or copy was cut "
            "short — verify application boot over USB-CDC)."
        ),
    )
    ap.add_argument("input", help="Input ELF or .bin firmware file")
    ap.add_argument("--port", help="Serial DFU port (e.g. /dev/ttyACM3)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--touch", action="store_true", help="Send 1200-baud touch to enter DFU first")
    ap.add_argument("--uf2", help="Optional path to write a padded 256B-block UF2 image")
    ap.add_argument(
        "--flash-uf2",
        help="Mounted UF2 bootloader drive (must contain INFO_UF2.TXT, e.g. /media/$USER/TECHOBOOT)",
    )
    ap.add_argument(
        "--expect-board",
        help="Optional non-empty substring required in INFO_UF2.TXT Model or Board-ID before --flash-uf2",
    )
    ap.add_argument("--base", type=lambda s: int(s, 0), default=APP_DEFAULT_BASE)
    ap.add_argument(
        "--allow-low-base",
        action="store_true",
        help="Allow --uf2 base addresses below 0x00026000 (overrides SoftDevice guard; refused with --flash-uf2)",
    )
    args = ap.parse_args(argv)

    if not args.uf2 and not args.flash_uf2 and not args.port:
        ap.error("no action specified: pass at least one of --port, --uf2, or --flash-uf2")
    if args.flash_uf2 and args.port:
        ap.error("--flash-uf2 and --port are mutually exclusive")
    if args.touch and not args.port:
        ap.error("--touch requires --port")
    if args.expect_board is not None and not args.flash_uf2:
        ap.error("--expect-board requires --flash-uf2")
    if args.expect_board is not None and not args.expect_board.strip():
        ap.error("--expect-board must not be empty")
    if args.allow_low_base and args.flash_uf2:
        ap.error("--allow-low-base cannot be combined with --flash-uf2")

    try:
        with open(args.input, "rb") as f:
            magic = f.read(4)
        if magic == b"\x7fELF":
            app_bin = elf_to_bin(args.input)
        else:
            with open(args.input, "rb") as f:
                app_bin = f.read()
        if app_bin[:4] == UF2_MAGIC_BYTES:
            raise ValueError("input file is already a UF2 image; pass a raw .bin or ELF file")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"[dfu] error reading input '{args.input}': {exc}", file=sys.stderr)
        return 1

    if args.uf2:
        try:
            write_uf2(app_bin, args.uf2, base_addr=args.base, allow_low_base=args.allow_low_base)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"[uf2] error: {exc}", file=sys.stderr)
            return 1

    if args.flash_uf2:
        try:
            info = read_uf2_drive_info(args.flash_uf2)
            model = info.get("Model", "?")
            board_id = info.get("Board-ID", "?")
            print(f"[uf2] target drive {args.flash_uf2}: Model='{model}' Board-ID='{board_id}'")
            if args.expect_board is not None:
                needle = args.expect_board.lower()
                if needle not in model.lower() and needle not in board_id.lower():
                    raise RuntimeError(
                        f"UF2 board mismatch: expected '{args.expect_board}', "
                        f"got Model='{model}' Board-ID='{board_id}'"
                    )
            dst = os.path.join(args.flash_uf2, "kestrel.uf2")
            blocks = write_uf2(
                app_bin,
                dst,
                base_addr=args.base,
                allow_low_base=False,
                expect_reboot_eio=True,
            )
            print(
                f"[uf2] copied {dst} ({blocks} blocks); wait for bootloader auto-reboot "
                "and verify the application banner over USB-CDC."
            )
        except Uf2SyncUnconfirmedError as exc:
            print(
                f"[uf2] warning: {exc} — verify application boot over USB-CDC.",
                file=sys.stderr,
            )
            return EXIT_SYNC_UNCONFIRMED
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"[uf2] error: {exc}", file=sys.stderr)
            return 1

    if args.port:
        try:
            # Validate image size/format BEFORE `--touch` kicks the board into bootloader mode.
            validated_bin = validate_app_bin(app_bin)
        except ValueError as exc:
            print(f"[dfu] error: {exc}", file=sys.stderr)
            return 1
        serial_exc = serial.SerialException if serial is not None else OSError
        dfu = None
        try:
            dfu = SerialDfu(args.port, baud=args.baud, touch=args.touch)
            dfu.flash_app(validated_bin)
        except (serial_exc, OSError, TimeoutError, RuntimeError) as exc:
            print(f"[dfu] error: {exc}", file=sys.stderr)
            print(f"[dfu] recovery: {SERIAL_RECOVERY_HINT}", file=sys.stderr)
            return 1
        finally:
            if dfu is not None:
                try:
                    dfu.close()
                except Exception:
                    pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
