#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Offline stdlib-only regression tests for tools/nrf52_dfu.py (UF2 + Serial DFU)."""

import contextlib
import errno
import io
import os
import struct
import tempfile
import types
import unittest
from unittest import mock

import nrf52_dfu


class FakeSerialException(Exception):
    pass


class FakeSerialTimeoutException(FakeSerialException):
    pass


class FakeSerialPort:
    """In-memory SLIP HCI responder that records wire frames and sleep timings."""

    def __init__(
        self,
        port,
        baud,
        timeout=None,
        write_timeout=None,
        events=None,
        fail_on_pkt=None,
        vanish_on_pkt=None,
        drop_ack_on_pkt=None,
    ):
        self.port = port
        self.baud = baud
        self.events = events if events is not None else []
        self.events.append(("open", port, baud))
        self.fail_on_pkt = fail_on_pkt
        self.vanish_on_pkt = vanish_on_pkt
        self.drop_ack_on_pkt = drop_ack_on_pkt
        self.closed = False
        self._tx_buf = bytearray()
        self._rx_buf = bytearray()
        self.packets = []  # list of (seq, payload)

    def reset_input_buffer(self):
        self._rx_buf.clear()

    def close(self):
        self.closed = True
        self.events.append(("close", self.port, self.baud))

    def write(self, data: bytes):
        self._tx_buf.extend(data)
        # Parse completed SLIP frames (0xC0 ... 0xC0)
        while True:
            try:
                start = self._tx_buf.index(0xC0)
                end = self._tx_buf.index(0xC0, start + 1)
            except ValueError:
                break
            raw = bytes(self._tx_buf[start + 1 : end])
            del self._tx_buf[: end + 1]
            if not raw:
                continue
            frame = nrf52_dfu.slip_decode(raw)
            assert len(frame) >= 6
            assert ((frame[0] + frame[1] + frame[2] + frame[3]) & 0xFF) == 0
            expected_crc = struct.unpack("<H", frame[-2:])[0]
            assert nrf52_dfu.calc_crc16(frame[:-2]) == expected_crc
            seq = frame[0] & 0x07
            payload = frame[4:-2]
            pkt_type = struct.unpack("<I", payload[:4])[0]
            pkt_idx = len(self.packets)
            self.packets.append((seq, pkt_type, payload))
            self.events.append(("pkt", pkt_type, len(payload)))
            if self.fail_on_pkt is not None and pkt_idx == self.fail_on_pkt:
                raise FakeSerialTimeoutException(f"simulated write timeout at pkt {pkt_idx}")
            if self.vanish_on_pkt is not None and pkt_idx == self.vanish_on_pkt:
                raise FakeSerialException("device reports readiness to read but returned no data")
            if self.drop_ack_on_pkt is not None and pkt_idx >= self.drop_ack_on_pkt:
                continue
            ack_num = (seq + 1) % 8
            b0 = (ack_num << 3) | 0x00  # pure ACK, no DIP
            b1 = 0
            b2 = 0
            b3 = (~(b0 + b1 + b2) + 1) & 0xFF
            self._rx_buf.extend(nrf52_dfu.slip_encode(bytes([b0, b1, b2, b3])))
        return len(data)

    def read(self, n: int) -> bytes:
        if not self._rx_buf:
            return b""
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out


class TestNrf52Dfu(unittest.TestCase):
    def test_safety_constants_match_nrf52840_layout_literals(self):
        self.assertEqual(nrf52_dfu.NRF52840_FAMILY_ID, 0xADA52840)
        self.assertEqual(nrf52_dfu.APP_DEFAULT_BASE, 0x00026000)
        self.assertEqual(nrf52_dfu.KENC_FLASH_BASE, 0x000E8000)
        self.assertEqual(nrf52_dfu.MAX_APP_BYTES, 0x000C2000)

    def test_uf2_pads_short_final_block_to_256_bytes_with_0xff(self):
        payload = bytes(range(256)) + b"\x11\x22\x33\x44\x55"
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "out.uf2")
            blocks = nrf52_dfu.write_uf2(payload, out_path)
            self.assertEqual(blocks, 2)
            with open(out_path, "rb") as f:
                raw = f.read()
            self.assertEqual(len(raw), 1024)
            for idx in range(2):
                blk = raw[idx * 512 : (idx + 1) * 512]
                m0, m1, flags, addr, psize, bno, nblks, fam = struct.unpack("<IIIIIIII", blk[:32])
                self.assertEqual(m0, 0x0A324655)
                self.assertEqual(m1, 0x9E5D5157)
                self.assertEqual(flags, 0x00002000)
                self.assertEqual(addr, 0x00026000 + idx * 256)
                self.assertEqual(psize, 256)
                self.assertEqual(bno, idx)
                self.assertEqual(nblks, 2)
                self.assertEqual(fam, 0xADA52840)
                self.assertEqual(struct.unpack("<I", blk[508:512])[0], 0x0AB16F30)
            self.assertEqual(raw[512 + 32 : 512 + 32 + 5], b"\x11\x22\x33\x44\x55")
            self.assertEqual(raw[512 + 32 + 5 : 512 + 32 + 256], b"\xff" * 251)

    def test_uf2_rejects_unaligned_out_of_bounds_empty_and_double_wrapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "bad.uf2")
            with self.assertRaises(ValueError):
                nrf52_dfu.write_uf2(b"", out_path)
            with self.assertRaises(ValueError):
                nrf52_dfu.write_uf2(b"\xaa" * 256, out_path, base_addr=0x00026004)
            with self.assertRaises(ValueError):
                nrf52_dfu.write_uf2(b"\xaa" * 256, out_path, base_addr=0x00001000)
            # One byte past 0x000E8000 (KENC storage base) must be rejected without creating output.
            with self.assertRaises(ValueError):
                nrf52_dfu.write_uf2(b"\xaa" * (0x000C2000 + 1), out_path)
            self.assertFalse(os.path.exists(out_path))
            # Exact fit up to 0x000E8000 is accepted.
            ok_path = os.path.join(tmp, "fit.uf2")
            self.assertEqual(nrf52_dfu.write_uf2(b"\xaa" * 0x000C2000, ok_path), 0x000C2000 // 256)
            # Passing an already-generated .uf2 as input must be refused.
            with open(ok_path, "rb") as f:
                uf2_bytes = f.read()
            with self.assertRaises(ValueError):
                nrf52_dfu.write_uf2(uf2_bytes, out_path)

    def test_read_uf2_drive_info_validates_presence_and_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                nrf52_dfu.read_uf2_drive_info(tmp)
            info_file = os.path.join(tmp, "INFO_UF2.TXT")
            with open(info_file, "w", encoding="utf-8") as f:
                f.write("junk file without expected keys\n")
            with self.assertRaises(RuntimeError):
                nrf52_dfu.read_uf2_drive_info(tmp)
            with open(info_file, "w", encoding="utf-8") as f:
                f.write("Model:\nBoard-ID:\n")
            with self.assertRaises(RuntimeError):
                nrf52_dfu.read_uf2_drive_info(tmp)
            with open(info_file, "w", encoding="utf-8") as f:
                f.write("UF2 Bootloader synthetic\nModel: Synthetic Board\nBoard-ID: SYNTH-01\n")
            info = nrf52_dfu.read_uf2_drive_info(tmp)
            self.assertEqual(info["Model"], "Synthetic Board")
            self.assertEqual(info["Board-ID"], "SYNTH-01")

    def test_cli_validation_and_uf2_sync_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "app.bin")
            with open(bin_path, "wb") as f:
                f.write(b"\x55" * 512)
            mount_dir = os.path.join(tmp, "mnt")
            os.makedirs(mount_dir)
            with open(os.path.join(mount_dir, "INFO_UF2.TXT"), "w", encoding="utf-8") as f:
                f.write("Model: Synthetic Board\nBoard-ID: SYNTH-01\n")

            # Argparse rejections (rc == 2), WITH valid INFO_UF2.TXT present so mutual-exclusion
            # and flag checks are genuinely exercised.
            for bad_argv in [
                [bin_path],
                [bin_path, "--flash-uf2", mount_dir, "--port", "/dev/ttyACM99"],
                [bin_path, "--uf2", os.path.join(tmp, "a.uf2"), "--expect-board", "Synth"],
                [bin_path, "--flash-uf2", mount_dir, "--expect-board", ""],
                [bin_path, "--uf2", os.path.join(tmp, "a.uf2"), "--touch"],
                [bin_path, "--flash-uf2", mount_dir, "--base", "0x1000", "--allow-low-base"],
            ]:
                with self.assertRaises(SystemExit) as ctx:
                    with contextlib.redirect_stderr(io.StringIO()):
                        nrf52_dfu.main(bad_argv)
                self.assertEqual(ctx.exception.code, 2, f"expected rc=2 for {bad_argv}")

            # Clean --flash-uf2 succeeds with rc=0 and prints copied.
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = nrf52_dfu.main([bin_path, "--flash-uf2", mount_dir, "--expect-board", "SYNTH-01"])
            self.assertEqual(rc, 0)
            self.assertIn("copied", out_buf.getvalue())

            # Board mismatch fails with rc=1.
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = nrf52_dfu.main([bin_path, "--flash-uf2", mount_dir, "--expect-board", "OTHER"])
            self.assertEqual(rc, 1)

            # Plain --uf2 with fsync EIO fails with rc=1 (never swallowed).
            with mock.patch("os.fsync", side_effect=OSError(errno.EIO, "Input/output error")):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    rc = nrf52_dfu.main([bin_path, "--uf2", os.path.join(tmp, "plain.uf2")])
                self.assertEqual(rc, 1)

            # --flash-uf2 with fsync EIO/ENXIO/ENODEV returns distinct rc=3 (UNCONFIRMED) and
            # NEVER prints 'copied'.
            for err_no in (errno.EIO, errno.ENXIO, errno.ENODEV):
                with mock.patch("os.fsync", side_effect=OSError(err_no, "sync failed")):
                    out_buf, err_buf = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                        rc = nrf52_dfu.main([bin_path, "--flash-uf2", mount_dir])
                    self.assertEqual(rc, 3)
                    self.assertNotIn("copied", out_buf.getvalue())
                    self.assertIn("UNCONFIRMED", err_buf.getvalue())

            # --flash-uf2 with fsync ENOSPC fails with rc=1 (not 3).
            with mock.patch("os.fsync", side_effect=OSError(errno.ENOSPC, "No space left")):
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = nrf52_dfu.main([bin_path, "--flash-uf2", mount_dir])
                self.assertEqual(rc, 1)

            # Already-UF2 input refused cleanly with rc=1.
            uf2_path = os.path.join(mount_dir, "kestrel.uf2")
            with contextlib.redirect_stderr(io.StringIO()):
                rc = nrf52_dfu.main([uf2_path, "--uf2", os.path.join(tmp, "double.uf2")])
            self.assertEqual(rc, 1)

    def test_serial_dfu_sequence_pauses_oversize_guard_and_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 10 chunks (5120 B = 1.25 flash pages) exercises idx==8 page-flush pause (0.105 s).
            bin_path = os.path.join(tmp, "app.bin")
            with open(bin_path, "wb") as f:
                f.write(bytes((i * 37) & 0xFF for i in range(5117)))  # odd length tests 4B pad

            events = []
            sleeps = []
            ports_created = []

            def make_fake_serial(fail_on_pkt=None, vanish_on_pkt=None, drop_ack_on_pkt=None):
                def _ctor(port, baud, timeout=None, write_timeout=None):
                    p = FakeSerialPort(
                        port,
                        baud,
                        timeout=timeout,
                        write_timeout=write_timeout,
                        events=events,
                        fail_on_pkt=fail_on_pkt,
                        vanish_on_pkt=vanish_on_pkt,
                        drop_ack_on_pkt=drop_ack_on_pkt,
                    )
                    ports_created.append(p)
                    return p

                return types.SimpleNamespace(
                    Serial=_ctor,
                    SerialException=FakeSerialException,
                    SerialTimeoutException=FakeSerialTimeoutException,
                )

            # 1. Clean serial run: verify START -> INIT -> 10 DATA -> STOP and 0.105 s page pause.
            with (
                mock.patch.object(nrf52_dfu, "serial", make_fake_serial()),
                mock.patch("time.sleep", side_effect=lambda s: sleeps.append(round(s, 3))),
            ):
                out_buf = io.StringIO()
                with contextlib.redirect_stdout(out_buf):
                    rc = nrf52_dfu.main([bin_path, "--port", "/dev/fake0"])
                self.assertEqual(rc, 0)
                self.assertIn("transport ACK received", out_buf.getvalue())
                pkt_types = [pt for (_, pt, _) in ports_created[-1].packets]
                self.assertEqual(
                    pkt_types,
                    [nrf52_dfu.DFU_START_PACKET, nrf52_dfu.DFU_INIT_PACKET]
                    + [nrf52_dfu.DFU_DATA_PACKET] * 10
                    + [nrf52_dfu.DFU_STOP_DATA_PACKET],
                )
                self.assertIn(0.105, sleeps)
                self.assertTrue(ports_created[-1].closed)

            # 2. Oversize image with --touch MUST be rejected BEFORE opening port at 1200 baud.
            oversize_path = os.path.join(tmp, "too_big.bin")
            with open(oversize_path, "wb") as f:
                f.write(b"\xaa" * (0x000C2000 + 4))
            events.clear()
            with mock.patch.object(nrf52_dfu, "serial", make_fake_serial()):
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = nrf52_dfu.main([oversize_path, "--port", "/dev/fake0", "--touch"])
                self.assertEqual(rc, 1)
                self.assertEqual(events, [])

            # 3. Write timeout on START (pkt 0), INIT (pkt 1), DATA (pkt 4), STOP (pkt 12) +
            # vanished port + ACK timeout all exit 1 cleanly with recovery hint and no traceback.
            for label, kwargs, expected_substr in [
                ("start_to", {"fail_on_pkt": 0}, "start packet"),
                ("init_to", {"fail_on_pkt": 1}, "init packet"),
                ("data_to", {"fail_on_pkt": 4}, "chunk 2/10"),
                ("stop_to", {"fail_on_pkt": 12}, "stop packet"),
                ("vanish", {"vanish_on_pkt": 3}, "readiness"),
                ("ack_to", {"drop_ack_on_pkt": 1}, "ACK timeout"),
            ]:
                # Virtual monotonic clock so ACK timeouts finish instantaneously.
                fake_t = [0.0]

                def fast_mono():
                    fake_t[0] += 10.0
                    return fake_t[0]

                err_buf = io.StringIO()
                with (
                    mock.patch.object(nrf52_dfu, "serial", make_fake_serial(**kwargs)),
                    mock.patch("time.sleep", return_value=None),
                    mock.patch("time.monotonic", side_effect=fast_mono),
                ):
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                        err_buf
                    ):
                        rc = nrf52_dfu.main([bin_path, "--port", "/dev/fake0"])
                self.assertEqual(rc, 1, label)
                err_text = err_buf.getvalue()
                self.assertIn(expected_substr, err_text, label)
                self.assertIn("recovery:", err_text, label)
                self.assertNotIn("Traceback", err_text, label)


if __name__ == "__main__":
    unittest.main()
