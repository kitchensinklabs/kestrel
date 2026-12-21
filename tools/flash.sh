#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
# One-command Kestrel v1 firmware builder & flasher for all supported boards.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Kestrel v1 Firmware Builder & Flasher

Usage:
  ./tools/flash.sh <board> [--port /dev/ttyACM*] [--build-only] [--uf2 [out.uf2]] [--bench-dev] [--erase-kenc]

Supported boards:
  tdeck          LilyGO T-Deck (ESP32-S3 + ST7789V 320x240 TFT + Keyboard + SX1262)
  t3s3           LilyGO TLora T3-S3 V1.x (ESP32-S3 + SSD1306 128x64 OLED + SX1262)
  xiao-s3        Seeed XIAO ESP32-S3 + Expansion Board + Wio-SX1262
  t5s3-pro       LilyGO T5-S3 4.7" E-Paper Pro (ESP32-S3 + ED047TC1 960x540 + SX1262)
  station-g2     B&Q Consulting Station G2 (ESP32-S3 + SH1107 128x64 OLED + PA/LNA SX1262)
  heltec-paper   Heltec Wireless Paper v1.1 (ESP32-S3 + JD79656 250x122 E-Paper + SX1262)
  tdongle-s3     LilyGO T-Dongle-S3 (ESP32-S3 + ST7735S 160x80 IPS + APA102 + BLE 5.0 Dongle)
  p4             LilyGO T-Display-P4 V1 (ESP32-P4 RISC-V + RM69A10 AMOLED + SX1262)
  techo          LilyGO T-Echo v1 (nRF52840 + 200x200 SSD1681 E-Paper + GPS + SX1262)
  techo-lite     LilyGO T-Echo Lite (nRF52840 + 192x176 GDEM0122T61 E-Paper + SX1262)
  dongle         Standalone nRF52840 USB BLE/Companion Dongle (Adafruit UF2 bootloader)
  dongle-nordic  Standalone nRF52840 USB Dongle (Nordic PCA10059 bootloader)

Options:
  --port DEV     Explicit serial port (auto-detected if omitted)
  --build-only   Build release firmware without flashing
  --uf2 [PATH]   (nRF52840 only) Generate a drag-and-drop UF2 image instead of Serial DFU
  --bench-dev    INSECURE lab-only build (plaintext debug CLI + shared test group key)
  --erase-kenc   Erase ONLY the KENC mutable state sectors (for STORAGE/EPOCH FAULT recovery;
                 NEVER erases separate OTA/PKI trust-floor regions)
  -h, --help     Show this help message
EOF
}

if [[ $# -lt 1 ]] || [[ "$1" == "-h" ]] || [[ "$1" == "--help" ]]; then
  usage
  exit 0
fi

BOARD="$1"
shift

PORT=""
BUILD_ONLY=0
MAKE_UF2=0
UF2_OUT=""
BENCH_DEV=0
ERASE_KENC=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)
      PORT="${2:?missing value for --port}"
      shift 2
      ;;
    --build-only)
      BUILD_ONLY=1
      shift
      ;;
    --bench-dev)
      BENCH_DEV=1
      echo "[flash.sh] WARNING: --bench-dev enabled (INSECURE plaintext CLI & shared test group key; lab use only)" >&2
      shift
      ;;
    --erase-kenc)
      ERASE_KENC=1
      shift
      ;;
    --uf2)
      MAKE_UF2=1
      if [[ $# -ge 2 && "$2" != --* ]]; then
        UF2_OUT="$2"
        shift 2
      else
        shift
      fi
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[flash.sh] unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$BOARD" in
  tdeck|t3s3|xiao-s3|t5s3-pro|station-g2|heltec-paper|tdongle-s3)
    if [[ -f "${HOME}/export-esp.sh" ]]; then
      # shellcheck disable=SC1091
      source "${HOME}/export-esp.sh" >/dev/null 2>&1 || true
    fi
    if ! command -v xtensa-esp32s3-elf-gcc >/dev/null 2>&1; then
      XT_BIN="$(find "${HOME}/.rustup/toolchains/esp" -maxdepth 4 -type d -name bin 2>/dev/null | grep xtensa-esp-elf | head -n 1 || true)"
      if [[ -n "$XT_BIN" ]]; then
        export PATH="${XT_BIN}:${PATH}"
      fi
    fi
    if ! rustup toolchain list | grep -q '^esp'; then
      echo "[flash.sh] missing Espressif Xtensa toolchain. Install with: cargo install espup && espup install --targets esp32s3" >&2
      exit 1
    fi
    FEATS="${BOARD}"
    [[ "$BENCH_DEV" -eq 1 ]] && FEATS="${BOARD},bench-dev"
    echo "[flash.sh] Building ESP32-S3 release firmware (--features ${FEATS})..."
    (cd "${ROOT_DIR}/firmware/esp32s3" && cargo +esp build --release --no-default-features --features "${FEATS}")
    ESP32S3_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/firmware/esp32s3/target}"
    ELF="${ESP32S3_TARGET_DIR}/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3"
    if [[ "$BUILD_ONLY" -eq 1 ]]; then
      echo "[flash.sh] Built: ${ELF}"
      exit 0
    fi
    command -v espflash >/dev/null 2>&1 || { echo "[flash.sh] install espflash with: cargo install espflash" >&2; exit 1; }
    PORT_ARGS=()
    [[ -n "$PORT" ]] && PORT_ARGS=(--port "$PORT")
    if [[ "$ERASE_KENC" -eq 1 ]]; then
      echo "[flash.sh] Erasing KENC sectors ONLY (0x9000..0xE000, 20 KiB) — trust-floor sectors untouched..."
      espflash erase-region --chip esp32s3 "${PORT_ARGS[@]}" 0x9000 0x5000
    fi
    echo "[flash.sh] Note: every LoRa board without a stored region boots Receive-Only (RX-ONLY); set a region via 'kestrel-cli cmd region <us915|eu868|eu868_1|au915|bench>' to enable LoRa TX."
    exec espflash flash --chip esp32s3 --baud 921600 "${PORT_ARGS[@]}" "$ELF"
    ;;

  p4)
    if ! rustup target list --installed | grep -q '^riscv32imafc-unknown-none-elf$'; then
      echo "[flash.sh] missing target. Install with: rustup target add riscv32imafc-unknown-none-elf" >&2
      exit 1
    fi
    FEAT_ARGS=()
    [[ "$BENCH_DEV" -eq 1 ]] && FEAT_ARGS=(--features bench-dev)
    echo "[flash.sh] Building ESP32-P4 release firmware..."
    (cd "${ROOT_DIR}/firmware/esp32p4" && cargo build --release "${FEAT_ARGS[@]}")
    ESP32P4_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/firmware/esp32p4/target}"
    ELF="${ESP32P4_TARGET_DIR}/riscv32imafc-unknown-none-elf/release/kestrel-fw-esp32p4"
    if [[ "$BUILD_ONLY" -eq 1 ]]; then
      echo "[flash.sh] Built: ${ELF}"
      exit 0
    fi
    command -v espflash >/dev/null 2>&1 || { echo "[flash.sh] install espflash with: cargo install espflash" >&2; exit 1; }
    PORT_ARGS=()
    [[ -n "$PORT" ]] && PORT_ARGS=(--port "$PORT")
    if [[ "$ERASE_KENC" -eq 1 ]]; then
      echo "[flash.sh] Erasing KENC sectors ONLY (0x9000..0xE000, 20 KiB) — trust-floor sectors untouched..."
      espflash erase-region --chip esp32p4 "${PORT_ARGS[@]}" 0x9000 0x5000
    fi
    echo "[flash.sh] Note: every LoRa board without a stored region boots Receive-Only (RX-ONLY); set a region via 'kestrel-cli cmd region <us915|eu868|eu868_1|au915|bench>' to enable LoRa TX."
    exec espflash flash --chip esp32p4 --min-chip-rev 1.0 --baud 921600 "${PORT_ARGS[@]}" "$ELF"
    ;;

  techo|techo-lite|dongle|dongle-nordic)
    # KC-42: `export-esp.sh` sets `LIBCLANG_PATH` to Espressif's clang, which breaks
    # `nrf-mpsl-sys` bindgen (`unknown type name uint32_t`). Unset it for nRF52840 builds.
    unset LIBCLANG_PATH
    if ! rustup target list --installed | grep -q '^thumbv7em-none-eabihf$'; then
      echo "[flash.sh] missing target. Install with: rustup target add thumbv7em-none-eabihf" >&2
      exit 1
    fi
    if [[ "$ERASE_KENC" -eq 1 && "$BUILD_ONLY" -eq 0 ]]; then
      # KC-10: Never silently ignore `--erase-kenc` on nRF52840 targets.
      KENC_ADDR="0x000E8000"
      [[ "$BOARD" == "dongle-nordic" ]] && KENC_ADDR="0x000DB000"
      if command -v nrfjprog >/dev/null 2>&1; then
        echo "[flash.sh] Erasing nRF52840 KENC sectors ONLY (${KENC_ADDR}, 5 pages = 20 KiB) via nrfjprog..."
        for p in 0 1 2 3 4; do
          PAGE_ADDR=$(printf "0x%08X" $(( KENC_ADDR + p * 4096 )))
          nrfjprog --family NRF52 --erasepage "${PAGE_ADDR}"
        done
      else
        echo "[flash.sh] ERROR: --erase-kenc on nRF52840 (${BOARD}) requires SWD (`nrfjprog`) to erase ${KENC_ADDR}..+20KiB." >&2
        echo "[flash.sh] Alternatively, hold the on-device user button for 5 seconds while in FAULT mode to wipe KENC locally." >&2
        exit 1
      fi
    fi
    FEATS="${BOARD}"
    [[ "$BENCH_DEV" -eq 1 ]] && FEATS="${BOARD},bench-dev"
    echo "[flash.sh] Building nRF52840 release firmware (--features ${FEATS})..."
    # Strip build-host home/workspace/Cargo-registry prefixes from shipped `.rodata` panic paths.
    # Passed via `--config` array concatenation (NEVER `RUSTFLAGS`, which would replace `-Tlink.x`).
    # `rustc --remap-path-prefix` is last-match-wins: broadest ($HOME) first, most specific last.
    CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
    NRF_REMAP_FLAGS="\"--remap-path-prefix=${HOME}=/h\", \"--remap-path-prefix=${ROOT_DIR}=/k\", \"--remap-path-prefix=${CARGO_HOME_DIR}/registry/src=/c\""
    for idx in "${CARGO_HOME_DIR}"/registry/src/*; do
      [[ -d "$idx" ]] && NRF_REMAP_FLAGS="${NRF_REMAP_FLAGS}, \"--remap-path-prefix=${idx}=/c\""
    done
    (cd "${ROOT_DIR}/firmware/nrf52840" && cargo build --release --no-default-features --features "${FEATS}" \
      --config "target.thumbv7em-none-eabihf.rustflags=[${NRF_REMAP_FLAGS}]")
    NRF_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/firmware/nrf52840/target}"
    ELF="${NRF_TARGET_DIR}/thumbv7em-none-eabihf/release/kestrel-fw-nrf52840"
    if command -v strings >/dev/null 2>&1; then
      if strings "$ELF" | grep -qE '/home/|/Users/|\.cargo/registry'; then
        echo "[flash.sh] ERROR: build-host path leaked into nRF52840 ELF ($ELF)" >&2
        exit 1
      fi
    fi
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    OBJCOPY="$(command -v objcopy || command -v arm-none-eabi-objcopy || command -v llvm-objcopy || find "${HOME}/.rustup" -name llvm-objcopy 2>/dev/null | head -n 1 || true)"
    [[ -n "$OBJCOPY" ]] || { echo "[flash.sh] objcopy/llvm-objcopy not found" >&2; exit 1; }
    if [[ "$BOARD" == "dongle-nordic" ]]; then
      # KC-37: `dongle-nordic` is linked at 0x00001000 for the Nordic PCA10059 Open USB Bootloader,
      # NOT Adafruit UF2/SLIP DFU at 0x00026000. Emit an Intel HEX image and refuse Adafruit UF2.
      if [[ "$MAKE_UF2" -eq 1 ]]; then
        echo "[flash.sh] ERROR: --uf2 is only for Adafruit UF2 bootloaders (0x26000); dongle-nordic is linked at 0x00001000 for Nordic Open USB Bootloader (.hex)." >&2
        exit 2
      fi
      OUT_HEX="${NRF_TARGET_DIR}/kestrel-dongle-nordic.hex"
      "$OBJCOPY" -O ihex "$ELF" "$OUT_HEX"
      echo "[flash.sh] Built Nordic Open USB Bootloader Intel HEX (base 0x00001000): ${OUT_HEX}"
      if [[ "$BUILD_ONLY" -eq 1 ]]; then
        exit 0
      fi
      if command -v nrfutil >/dev/null 2>&1 && [[ -n "$PORT" ]]; then
        PKG="${TMP_DIR}/kestrel-dongle-nordic.zip"
        nrfutil pkg generate --hw-version 52 --sd-req 0x00 --application "$OUT_HEX" --application-version 1 "$PKG"
        exec nrfutil dfu usb-serial -pkg "$PKG" -p "$PORT"
      fi
      echo "[flash.sh] Flash ${OUT_HEX} with nRF Connect Programmer or 'nrfutil pkg generate' + 'nrfutil dfu usb-serial -p /dev/ttyACM*' (Nordic Open USB Bootloader)." >&2
      exit 1
    fi
    BIN="${TMP_DIR}/kestrel-${BOARD}.bin"
    "$OBJCOPY" -O binary "$ELF" "$BIN"
    if [[ "$MAKE_UF2" -eq 1 ]]; then
      UF2_OUT="${UF2_OUT:-${NRF_TARGET_DIR}/kestrel-${BOARD}.uf2}"
      python3 "${ROOT_DIR}/tools/nrf52_dfu.py" --uf2 "$UF2_OUT" "$BIN"
      echo "[flash.sh] Copy ${UF2_OUT} onto the mounted TECHOBOOT / DFU USB drive."
      if [[ "$BOARD" == "techo" || "$BOARD" == "techo-lite" ]]; then
        echo "[flash.sh] Note: every LoRa board without a stored region boots Receive-Only (RX-ONLY); set a region via 'kestrel-cli cmd region <us915|eu868|eu868_1|au915|bench>' to enable LoRa TX."
      fi
      exit 0
    fi
    if [[ "$BUILD_ONLY" -eq 1 ]]; then
      OUT_BIN="${NRF_TARGET_DIR}/kestrel-${BOARD}.bin"
      cp "$BIN" "$OUT_BIN"
      echo "[flash.sh] Built: ${OUT_BIN}"
      exit 0
    fi
    if [[ -z "$PORT" ]]; then
      echo "[flash.sh] Put ${BOARD} into Serial DFU (send 'dfu_serial' over USB-CDC) and pass --port /dev/ttyACM*, or double-tap Reset and use --uf2 / tools/nrf52_dfu.py --flash-uf2." >&2
      exit 1
    fi
    python3 "${ROOT_DIR}/tools/nrf52_dfu.py" --port "$PORT" "$BIN"
    if [[ "$BOARD" == "techo" || "$BOARD" == "techo-lite" ]]; then
      echo "[flash.sh] Note: every LoRa board without a stored region boots Receive-Only (RX-ONLY); set a region via 'kestrel-cli cmd region <us915|eu868|eu868_1|au915|bench>' to enable LoRa TX."
    fi
    ;;

  *)
    echo "[flash.sh] unsupported board: ${BOARD}" >&2
    usage >&2
    exit 2
    ;;
esac
