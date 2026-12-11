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

require_tool qemu-system-x86_64

# Discover the standard Debian/Ubuntu firmware locations when the caller has
# not supplied explicit paths. Explicit invalid paths remain an error.
if [[ -z "${OVMF_CODE:-}" ]]; then
    for candidate in \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.fd \
        /usr/share/edk2/x64/OVMF_CODE.4m.fd \
        /usr/share/qemu/OVMF_CODE.fd; do
        if [[ -r "$candidate" ]]; then OVMF_CODE="$candidate"; export OVMF_CODE; break; fi
    done
fi
if [[ -z "${OVMF_VARS:-}" ]]; then
    for candidate in \
        /usr/share/OVMF/OVMF_VARS.fd \
        /usr/share/OVMF/OVMF_VARS_4M.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.fd \
        /usr/share/edk2/x64/OVMF_VARS.4m.fd \
        /usr/share/qemu/OVMF_VARS.fd; do
        if [[ -r "$candidate" ]]; then OVMF_VARS="$candidate"; export OVMF_VARS; break; fi
    done
fi

if [[ -z "${OVMF_CODE:-}" || ! -f "$OVMF_CODE" ]]; then
    printf 'Set OVMF_CODE to a readable OVMF_CODE.fd firmware file.\n' >&2
    exit 2
fi
if [[ -z "${OVMF_VARS:-}" || ! -f "$OVMF_VARS" ]]; then
    printf 'Set OVMF_VARS to a readable OVMF_VARS.fd template file.\n' >&2
    exit 2
fi
if [[ ! -d "$ESP/EFI/BOOT" || ! -f "$ESP/EFI/BOOT/BOOTX64.EFI" ]]; then
    printf 'Missing build/esp. Run make build first.\n' >&2
    exit 2
fi

cp "$OVMF_VARS" "$BUILD/OVMF_VARS.fd"

exec qemu-system-x86_64 \
    -machine q35,accel=tcg \
    -cpu max \
    -m 2048 \
    -smp 2 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file="$BUILD/OVMF_VARS.fd" \
    -drive format=raw,file="fat:rw:$ESP" \
    -serial stdio \
    -no-reboot \
    -no-shutdown
