#!/usr/bin/env bash
# Install the packages needed for native assembly and UEFI/QEMU validation.
# Safe by default: package installation only occurs with the explicit --apply flag.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLY=0
case "${1:-}" in
    "") ;;
    --apply) APPLY=1 ;;
    -h|--help)
        printf 'Usage: %s [--apply]\n' "$0"
        printf 'Without --apply, print the package commands without changing the host.\n'
        exit 0
        ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
esac

if [[ ! -r /etc/debian_version ]] || ! command -v apt-get >/dev/null 2>&1; then
    printf 'Unsupported package environment. Install NASM, QEMU, OVMF, and LLVM lld using your distribution package manager.\n' >&2
    exit 2
fi

PACKAGES=(nasm qemu-system-x86 ovmf)
if ! command -v lld-link >/dev/null 2>&1 || ! command -v ld.lld >/dev/null 2>&1; then
    PACKAGES+=(lld)
fi

printf 'Project Assembly toolchain packages: %s\n' "${PACKAGES[*]}"
if (( APPLY == 0 )); then
    printf '\nNo changes made. To install, run:\n'
    printf '  sudo apt-get update && sudo apt-get install %s\n' "${PACKAGES[*]}"
    printf 'Or run this script with --apply as root.\n'
    exit 0
fi

if (( EUID != 0 )); then
    printf 'Run with sudo: sudo %s --apply\n' "$0" >&2
    exit 2
fi

printf '[1/2] Refreshing package indexes...\n'
if ! apt-get update; then
    printf 'Package-index refresh failed; no packages were installed. Check network and repository configuration, then retry.\n' >&2
    exit 3
fi
printf '[2/2] Installing native-build and VM packages...\n'
apt-get install -y --no-install-recommends "${PACKAGES[@]}"
python3 "$ROOT/tools/check_environment.py"
