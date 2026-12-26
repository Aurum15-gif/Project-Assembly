#!/usr/bin/env bash
# Test the desktop and build it for the Debian of the target system. A program does not run
# with an older C library than the one that it was built with, so this uses Debian's own, in a
# container. The Rust toolchain is the installed one. Xwayland ends at once without libEGL.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for tool in docker cargo rustup; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
CARGO_FILES="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_FILES="${RUSTUP_HOME:-$HOME/.rustup}"
docker run --rm -v "$ROOT:/source" -v "$CARGO_FILES:/cargo" -v "$RUSTUP_FILES:/rustup:ro" -w /source/desktop \
    -e CARGO_HOME=/cargo -e RUSTUP_HOME=/rustup -e OWNER="$(id -u):$(id -g)" debian:bookworm bash -ec '
    apt-get -o Acquire::Retries=3 update -q
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -qy --no-install-recommends \
        ca-certificates gcc libc6-dev pkg-config libxkbcommon-dev libpixman-1-dev fonts-inter xwayland libegl1 > /dev/null
    # The new files belong to who runs this. Xwayland only lets in programs of its own user,
    # which it looks up by name.
    if ! getent passwd "${OWNER%:*}" > /dev/null; then
        echo "builder:x:$OWNER::/tmp:/bin/bash" >> /etc/passwd
    fi
    export PATH=/cargo/bin:$PATH HOME=/tmp
    setpriv --reuid="${OWNER%:*}" --regid="${OWNER#*:}" --clear-groups bash -ec "
        cargo test --release --locked
        cargo build --release --locked
    "
'
ls -l "$ROOT/desktop/target/release/project-rust-desktop"
