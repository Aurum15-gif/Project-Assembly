#!/usr/bin/env bash
# Install the Rust toolchain pinned in kernel/rust/rust-toolchain.toml with
# rustup, for the current user (not root), including the kernel and UEFI targets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_FILE="$ROOT/kernel/rust/rust-toolchain.toml"
CHANNEL="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$TOOLCHAIN_FILE")"
if [[ ! "$CHANNEL" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'Expected an exact x.y.z channel in %s, got %q\n' "$TOOLCHAIN_FILE" "$CHANNEL" >&2
    exit 2
fi
if ! command -v rustup >/dev/null 2>&1; then
    printf 'rustup is required to install Rust %s; see https://rustup.rs\n' "$CHANNEL" >&2
    exit 127
fi
rustup toolchain install "$CHANNEL" --profile minimal \
    --target x86_64-unknown-none --target x86_64-unknown-uefi
(cd "$ROOT/kernel/rust" && rustc --version && cargo --version)
