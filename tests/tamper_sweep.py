#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Tamper-sweep verifier: mutating any `expected*` field in any vector MUST fail verify_vectors."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import verify_vectors  # noqa: E402


def mutate_value(v):
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v ^ 1
    if isinstance(v, str):
        if len(v) >= 2 and all(c in "0123456789abcdef" for c in v):
            flipped = f"{(int(v[:2], 16) ^ 0xFF):02x}" + v[2:]
            return flipped
        return v + "_TAMPERED"
    if isinstance(v, list) and v:
        out = list(v)
        out[0] = mutate_value(out[0])
        return out
    return v


def collect_expected_paths(obj, prefix=()):
    paths = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = prefix + (k,)
            if isinstance(k, str) and k.startswith("expected"):
                if isinstance(v, dict):
                    for sk in v:
                        paths.append(p + (sk,))
                else:
                    paths.append(p)
            else:
                paths.extend(collect_expected_paths(v, p))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            paths.extend(collect_expected_paths(item, prefix + (i,)))
    return paths


def set_at(obj, path, val):
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = val


def get_at(obj, path):
    cur = obj
    for key in path:
        cur = cur[key]
    return cur


# Fields verified strictly by the Rust conformance test suite because Python CI intentionally
# runs with stdlib + `cryptography` only (no Python QR library):
# - `expected_qr_blake2s_hex` is verified in `crates/kestrel-core/tests/conformance_vectors.rs::vec_11_recovery_and_ksrb`.
RUST_ONLY_EXPECTED_PATHS = {
    ("11_recovery_and_ksrb.json", ("expected_qr_blake2s_hex",)),
}


def main() -> None:
    src_dir = ROOT / "tests" / "vectors"
    tested = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp) / "vectors"
        shutil.copytree(src_dir, tmp_dir)
        for vf in sorted(tmp_dir.glob("*.json")):
            original = json.loads(vf.read_text(encoding="utf-8"))
            paths = collect_expected_paths(original)
            for p in paths:
                if (vf.name, p) in RUST_ONLY_EXPECTED_PATHS:
                    continue
                mutated = copy.deepcopy(original)
                old_val = get_at(mutated, p)
                new_val = mutate_value(old_val)
                set_at(mutated, p, new_val)
                vf.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
                failed = False
                try:
                    verify_vectors.run_all(tmp_dir)
                except Exception:
                    failed = True
                finally:
                    vf.write_text(json.dumps(original, indent=2), encoding="utf-8")
                if not failed:
                    raise SystemExit(f"TAMPER_SWEEP_FAIL: {vf.name} path={p} was NOT caught!")
                tested += 1
    print(f"TAMPER_SWEEP_OK: {tested}/{tested} single-field mutations caught loudly")


if __name__ == "__main__":
    main()
