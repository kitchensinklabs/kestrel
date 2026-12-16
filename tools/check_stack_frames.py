#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Static ELF stack-frame budget checker for Kestrel firmware images.

Supports Xtensa (ESP32-S3), ARM Thumb-2 (nRF52840), and RISC-V (ESP32-P4).
Measures each function's prologue stack allocation against the ELF's available
CPU stack region and fails non-zero if any single frame exceeds `--max-pct`
(default: 50.0% of stack region).
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys


def find_tool(candidates):
    for c in candidates:
        if os.path.isabs(c) and os.path.exists(c):
            return c
        found = shutil.which(c)
        if found:
            return found
    return None


def detect_arch(elf_path):
    hdr = subprocess.check_output(["readelf", "-h", elf_path], text=True)
    m = re.search(r"Machine:\s+(.+)", hdr)
    machine = m.group(1).strip() if m else ""
    if "Xtensa" in machine:
        return "xtensa"
    if "ARM" in machine:
        return "arm"
    if "RISC-V" in machine:
        return "riscv"
    raise RuntimeError(f"Unsupported ELF machine '{machine}' for {elf_path}")


def stack_region_bytes(elf_path, arch):
    if arch == "arm":
        # nRF52840 SRAM top is 0x2004_0000; stack grows down toward end of .bss/.uninit.
        out = subprocess.check_output(["readelf", "-S", elf_path], text=True)
        bss_end = 0
        for line in out.splitlines():
            for sec in (".data", ".bss", ".uninit"):
                if re.search(rf"\s{re.escape(sec)}\s", line):
                    parts = line.split()
                    idx = parts.index(sec)
                    addr = int(parts[idx + 2], 16)
                    size = int(parts[idx + 4], 16)
                    if 0x2000_0000 <= addr < 0x2004_0000:
                        bss_end = max(bss_end, addr + size)
        if bss_end == 0:
            raise RuntimeError(f"Could not determine RAM .bss end in {elf_path}")
        return 0x2004_0000 - bss_end

    # ESP32-S3 / ESP32-P4 export _stack_start_cpu0 and _stack_end_cpu0.
    nm_candidates = ["llvm-nm", "nm"]
    if arch == "xtensa":
        nm_candidates = (
            glob.glob("/home/*/.rustup/toolchains/esp/**/xtensa-esp32s3-elf-nm", recursive=True)
            + ["xtensa-esp32s3-elf-nm"]
            + nm_candidates
        )
    nm_tool = find_tool(nm_candidates)
    if not nm_tool:
        raise RuntimeError(f"No nm tool found for {arch}")
    out = subprocess.check_output([nm_tool, elf_path], text=True)
    start_addr = None
    end_addr = None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            name = parts[-1]
            if name == "_stack_start_cpu0":
                start_addr = int(parts[0], 16)
            elif name == "_stack_end_cpu0":
                end_addr = int(parts[0], 16)
    if start_addr is None or end_addr is None or start_addr <= end_addr:
        raise RuntimeError(f"Could not find _stack_start_cpu0/_stack_end_cpu0 in {elf_path}")
    return start_addr - end_addr


def parse_xtensa_frames(elf_path):
    objdump = find_tool(
        glob.glob("/home/*/.rustup/toolchains/esp/**/xtensa-esp32s3-elf-objdump", recursive=True)
        + ["xtensa-esp32s3-elf-objdump"]
    )
    if not objdump:
        raise RuntimeError("xtensa-esp32s3-elf-objdump not found")
    dis = subprocess.check_output([objdump, "-d", "-C", elf_path], text=True)
    frames = []
    cur_fn = None
    entry_sz = 0
    movsp_sz = 0
    insn_idx = 0
    recent = []
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            if cur_fn and (entry_sz + movsp_sz) > 0:
                frames.append((entry_sz + movsp_sz, cur_fn))
            cur_fn = m.group(1)
            entry_sz = 0
            movsp_sz = 0
            insn_idx = 0
            recent = []
            continue
        if cur_fn is None or not re.match(r"^\s*[0-9a-f]+:", line):
            continue
        insn_idx += 1
        if insn_idx > 12:
            continue
        recent.append(line)
        if insn_idx <= 2:
            me = re.search(r"\bentry\s+a1,\s*(0x[0-9a-f]+|\d+)", line)
            if me:
                entry_sz = max(entry_sz, int(me.group(1), 0))
        if re.search(r"\bmovsp\s+a1,", line):
            for prev in reversed(recent[-6:]):
                ml = re.search(r"\(([0-9a-f]+)\b", prev)
                if ml:
                    val = int(ml.group(1), 16)
                    if val < 0x10_0000:
                        movsp_sz = max(movsp_sz, val)
                    break
    if cur_fn and (entry_sz + movsp_sz) > 0:
        frames.append((entry_sz + movsp_sz, cur_fn))
    return frames


def parse_arm_frames(elf_path):
    objdump = find_tool(["llvm-objdump", "arm-none-eabi-objdump", "llvm-objdump-21", "llvm-objdump-20", "llvm-objdump-19", "llvm-objdump-18"])
    if not objdump:
        raise RuntimeError("Neither llvm-objdump nor arm-none-eabi-objdump found")
    dis = subprocess.check_output([objdump, "-d", "-C", elf_path], text=True)
    frames = []
    cur_fn = None
    prolog_done = False
    prolog_insns = 0
    frame_sz = 0
    regs = {}
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            if cur_fn and frame_sz > 0:
                frames.append((frame_sz, cur_fn))
            cur_fn = m.group(1)
            prolog_done = False
            prolog_insns = 0
            frame_sz = 0
            regs = {}
            continue
        if cur_fn is None or prolog_done:
            continue
        if not re.match(r"^\s*[0-9a-f]+:", line):
            continue
        prolog_insns += 1
        if prolog_insns > 24:
            prolog_done = True
            continue
        # Stop prologue tracking at first control-flow instruction.
        if re.search(r"\t(?:b|bl|blx|bx|cbz|cbnz|tbb|tbh)(?:\.[nw])?\b", line):
            prolog_done = True
            continue
        # push {r4..lr} / vpush {d8..}
        mp = re.search(r"\bpush(?:\.w)?\s+\{([^}]+)\}", line)
        if mp:
            frame_sz += 4 * len(mp.group(1).split(","))
            continue
        mv = re.search(r"\bvpush\s+\{([^}]+)\}", line)
        if mv:
            frame_sz += 8 * len(mv.group(1).split(","))
            continue
        ms = re.search(r"\bsub(?:w|\.w)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)", line)
        if ms:
            frame_sz += int(ms.group(1), 0)
            continue
        mw = re.search(r"\bmovw\s+(r\d+|ip),\s*#(0x[0-9a-f]+|\d+)", line)
        if mw:
            regs[mw.group(1)] = int(mw.group(2), 0)
        mt = re.search(r"\bmovt\s+(r\d+|ip),\s*#(0x[0-9a-f]+|\d+)", line)
        if mt:
            regs[mt.group(1)] = (regs.get(mt.group(1), 0) & 0xFFFF) | (int(mt.group(2), 0) << 16)
        ma = re.search(r"\badd\s+sp,\s*(r\d+|ip)\b", line)
        if ma and ma.group(1) in regs:
            v = regs[ma.group(1)]
            if v > 0x8000_0000:
                frame_sz += 0x1_0000_0000 - v
        mr = re.search(r"\bsub(?:\.w)?\s+sp,\s*(?:sp,\s*)?(r\d+|ip)\b", line)
        if mr and mr.group(1) in regs:
            frame_sz += regs[mr.group(1)]
    if cur_fn and frame_sz > 0:
        frames.append((frame_sz, cur_fn))
    return frames


def parse_riscv_frames(elf_path):
    objdump = find_tool(["llvm-objdump", "riscv32-esp-elf-objdump", "llvm-objdump-21", "llvm-objdump-20", "llvm-objdump-19", "llvm-objdump-18"])
    if not objdump:
        raise RuntimeError("Neither llvm-objdump nor riscv32-esp-elf-objdump found")
    dis = subprocess.check_output([objdump, "-d", "-C", elf_path], text=True)
    frames = []
    cur_fn = None
    prolog_done = False
    prolog_insns = 0
    frame_sz = 0
    regs = {}
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            if cur_fn and frame_sz > 0:
                frames.append((frame_sz, cur_fn))
            cur_fn = m.group(1)
            prolog_done = False
            prolog_insns = 0
            frame_sz = 0
            regs = {}
            continue
        if cur_fn is None or prolog_done:
            continue
        if not re.match(r"^\s*[0-9a-f]+:", line):
            continue
        prolog_insns += 1
        if prolog_insns > 28:
            prolog_done = True
            continue
        if re.search(r"\t(?:j|jr|jal|jalr|ret|beq|bne|blt|bge|bltu|bgeu|beqz|bnez)\b", line):
            prolog_done = True
            continue
        ma = re.search(r"\baddi\s+sp,\s*sp,\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if ma:
            val = int(ma.group(1), 0)
            if val < 0:
                frame_sz += -val
            continue
        ml = re.search(r"\blui\s+([a-z0-9]+),\s*(0x[0-9a-f]+|\d+)", line)
        if ml:
            regs[ml.group(1)] = (int(ml.group(2), 0) << 12) & 0xFFFF_FFFF
            continue
        mi = re.search(r"\baddi\s+([a-z0-9]+),\s*([a-z0-9]+),\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if mi and mi.group(2) in regs:
            regs[mi.group(1)] = (regs[mi.group(2)] + int(mi.group(3), 0)) & 0xFFFF_FFFF
            continue
        mli = re.search(r"\bli\s+([a-z0-9]+),\s*(-?(?:0x[0-9a-f]+|\d+))", line)
        if mli:
            regs[mli.group(1)] = int(mli.group(2), 0) & 0xFFFF_FFFF
            continue
        msub = re.search(r"\bsub\s+sp,\s*sp,\s*([a-z0-9]+)\b", line)
        if msub and msub.group(1) in regs:
            v = regs[msub.group(1)]
            if v < 0x10_0000:
                frame_sz += v
            continue
        madd = re.search(r"\badd\s+sp,\s*sp,\s*([a-z0-9]+)\b", line)
        if madd and madd.group(1) in regs:
            v = regs[madd.group(1)]
            if v > 0x8000_0000:
                frame_sz += 0x1_0000_0000 - v
            continue
    if cur_fn and frame_sz > 0:
        frames.append((frame_sz, cur_fn))
    return frames


def check_elf(elf_path, max_pct, top_n, min_stack_region_bytes=0):
    arch = detect_arch(elf_path)
    stack_avail = stack_region_bytes(elf_path, arch)
    if arch == "xtensa":
        frames = parse_xtensa_frames(elf_path)
    elif arch == "arm":
        frames = parse_arm_frames(elf_path)
    else:
        frames = parse_riscv_frames(elf_path)

    if not frames:
        raise RuntimeError(
            f"No symbols/frames parsed from {elf_path} (build with strip=false / debuginfo)"
        )
    frames.sort(reverse=True)
    max_sz, max_fn = frames[0]
    pct = 100.0 * max_sz / stack_avail
    floor_ok = stack_avail >= min_stack_region_bytes
    pct_ok = pct <= max_pct
    ok = floor_ok and pct_ok
    status = "PASS" if ok else "FAIL"
    floor_note = (
        f" >= {min_stack_region_bytes} B"
        if min_stack_region_bytes > 0 and floor_ok
        else (f" < {min_stack_region_bytes} B FLOOR FAIL" if min_stack_region_bytes > 0 else "")
    )
    print(
        f"[{status}] {os.path.basename(elf_path)} ({arch}): "
        f"stack={stack_avail} B ({stack_avail / 1024:.1f} KiB{floor_note}), "
        f"max_frame={max_sz} B ({pct:.1f}% <= {max_pct:.1f}%) in {max_fn.split('>::')[-1][:72]}"
    )
    for sz, fn in frames[:top_n]:
        print(f"    {sz:8d} B  ({100.0 * sz / stack_avail:5.1f}%)  {fn.split('>::')[-1][:80]}")
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("elfs", nargs="+", help="Path(s) to unstripped firmware ELF binaries")
    ap.add_argument("--max-pct", type=float, default=50.0, help="Max allowed single-frame %% of stack")
    ap.add_argument(
        "--min-stack-region-bytes",
        type=int,
        default=0,
        help="Minimum allowed absolute stack region size in bytes (e.g., 81920 for nRF52840)",
    )
    ap.add_argument("--top", type=int, default=5, help="Number of largest frames to print per ELF")
    args = ap.parse_args()

    all_ok = True
    for elf in args.elfs:
        ok = check_elf(elf, args.max_pct, args.top, args.min_stack_region_bytes)
        all_ok = all_ok and ok
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
