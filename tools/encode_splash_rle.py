#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Encode Kestrel colour/e-paper splash PNGs into compact lossless 4-bit alpha RLE.

Binary format (`*.rle4.bin`, decoded by `kestrel_bench_app::splash::decode_rle4_runs`):
  - Each run begins with 1 header byte `b`:
      alpha = (b >> 4) & 0x0F   # 0 = background/paper, 15 = full ink/foreground
      short = b & 0x0F
  - If `short != 0`: run length is `short` pixels (1..=15).
  - If `short == 0`: followed by 2 little-endian bytes giving a u16 run length (1..=65535).
"""

import argparse
import os
import struct
import sys
from PIL import Image

LIGHT_INK_LUMA = 17.0     # #111111
LIGHT_PAPER_LUMA = 242.0  # #F4F2EE


def encode_rle4(alphas: list[int]) -> bytes:
    out = bytearray()
    i = 0
    n = len(alphas)
    while i < n:
        a = alphas[i] & 0x0F
        j = i + 1
        while j < n and (alphas[j] & 0x0F) == a and (j - i) < 65535:
            j += 1
        run = j - i
        if run <= 15:
            out.append((a << 4) | run)
        else:
            out.append(a << 4)
            out += struct.pack("<H", run)
        i = j
    return bytes(out)


def decode_rle4(data: bytes) -> list[int]:
    out: list[int] = []
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        i += 1
        alpha = (b >> 4) & 0x0F
        short = b & 0x0F
        if short != 0:
            run = short
        else:
            if i + 2 > n:
                raise ValueError("truncated extended RLE4 run")
            (run,) = struct.unpack_from("<H", data, i)
            i += 2
            if run == 0:
                raise ValueError("zero-length extended RLE4 run")
        out.extend([alpha] * run)
    return out


def png_to_rle4(png_path: str, target_size: tuple[int, int] | None = None) -> bytes:
    im = Image.open(png_path).convert("L")
    if target_size is not None and im.size != target_size:
        im = im.resize(target_size, Image.Resampling.BOX)
    px = list(im.get_flattened_data() if hasattr(im, "get_flattened_data") else im.getdata())
    denom = LIGHT_PAPER_LUMA - LIGHT_INK_LUMA
    alphas = [max(0, min(15, round((LIGHT_PAPER_LUMA - v) * 15.0 / denom))) for v in px]
    enc = encode_rle4(alphas)
    dec = decode_rle4(enc)
    if dec != alphas:
        raise RuntimeError(f"round-trip mismatch for {png_path}")
    return enc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("src_dir", help="Path to extracted kestrel-logo-final/ directory")
    ap.add_argument("out_dir", help="Path to repository assets/brand/ directory")
    args = ap.parse_args()

    svg_out = os.path.join(args.out_dir, "svg")
    splash_out = os.path.join(args.out_dir, "splash")
    os.makedirs(svg_out, exist_ok=True)
    os.makedirs(splash_out, exist_ok=True)

    spdx_svg = "<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->\n"
    for name in (
        "kestrel_mark.svg",
        "kestrel_mark_small.svg",
        "kestrel_wordmark.svg",
        "kestrel_lockup_horizontal.svg",
        "kestrel_lockup_stacked.svg",
    ):
        src = os.path.join(args.src_dir, "svg", name)
        txt = open(src, "r", encoding="utf-8").read().lstrip()
        if "SPDX-License-Identifier" not in txt:
            txt = spdx_svg + txt
        if not txt.endswith("\n"):
            txt += "\n"
        dst = os.path.join(svg_out, name)
        open(dst, "w", encoding="utf-8").write(txt)
        print(f"svg    {name:34s} {len(txt):6d} B")

    for name, expected_bytes in (
        ("splash_k-wing_t-echo_200x200_1bit.bin", 5000),
        ("splash_k-wing_t-echo-lite_192x176_1bit.bin", 4224),
        ("splash_k-wing_oled_128x64_1bit.bin", 1024),
    ):
        raw = open(os.path.join(args.src_dir, "splash_1bit", name), "rb").read()
        if len(raw) != expected_bytes:
            raise RuntimeError(f"{name}: expected {expected_bytes} B, got {len(raw)} B")
        open(os.path.join(splash_out, name), "wb").write(raw)
        print(f"1bit   {name:42s} {len(raw):6d} B")

    rle_jobs = [
        ("splash_k-wing_t-deck_320x240_light.png", "splash_k-wing_t-deck_320x240_rle4.bin", (320, 240)),
        ("splash_k-wing_epaper_960x540_light.png", "splash_k-wing_epaper_480x270_rle4.bin", (480, 270)),
        ("splash_k-wing_amoled_568x1232_light.png", "splash_k-wing_amoled_568x1232_rle4.bin", (568, 1232)),
        ("splash_k-wing_t-dongle_160x80_light.png", "splash_k-wing_t-dongle_160x80_rle4.bin", (160, 80)),
    ]
    for src_png, out_bin, size in rle_jobs:
        enc = png_to_rle4(os.path.join(args.src_dir, "splash_colour", src_png), size)
        open(os.path.join(splash_out, out_bin), "wb").write(enc)
        print(f"rle4   {out_bin:42s} {len(enc):6d} B  ({size[0]}x{size[1]})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
