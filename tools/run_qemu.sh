#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
ESP="$BUILD/esp"

require_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf 'Missing virtual-test tool: %s\n' "$1" >&2
        exit 127
    fi
}

require_tool python3
require_tool qemu-system-x86_64

# Resolve the pair through the same policy as make doctor and the bounded
# headless boot test. In particular, never mix firmware variants or accept
# hard-linked CODE/VARS aliases. The helper emits exactly two path lines.
if ! firmware_output="$(python3 "$ROOT/tools/ovmf_firmware.py" --print-paths)"; then
    printf '[BLOCKED] OVMF firmware pair unavailable: %s\n' "${firmware_output:-see diagnostic above}" >&2
    exit 2
fi
mapfile -t firmware_pair <<< "$firmware_output"
if [[ "${#firmware_pair[@]}" -ne 2 || -z "${firmware_pair[0]}" || -z "${firmware_pair[1]}" ]]; then
    printf '[BLOCKED] OVMF resolver returned an invalid firmware pair.\n' >&2
    exit 2
fi
OVMF_CODE="${firmware_pair[0]}"
OVMF_VARS="${firmware_pair[1]}"

if [[ ! -f "$ESP/EFI/BOOT/BOOTX64.EFI" || ! -f "$ESP/EFI/PROJECT/KERNEL.BIN" ]]; then
    printf 'Missing build/esp EFI loader or kernel. Run make build first.\n' >&2
    exit 2
fi

# Firmware variable stores are writable state. Every interactive launch gets
# a private overlay; the source template and pre-existing build files remain
# untouched. An EXIT trap removes the overlay on normal exit and signals.
VARS_DIR="$(mktemp -d "$BUILD/.ovmf-vars.XXXXXX")"
cleanup() {
    rm -rf -- "$VARS_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
VARS_COPY="$VARS_DIR/OVMF_VARS.fd"
cp -- "$OVMF_VARS" "$VARS_COPY"

qemu-system-x86_64 \
    -machine q35,accel=tcg \
    -cpu max \
    -m 2048 \
    -smp 2 \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$VARS_COPY" \
    -drive "format=raw,file=fat:rw:$ESP" \
    -serial stdio \
    -no-reboot \
    -no-shutdown
