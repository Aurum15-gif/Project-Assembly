#!/usr/bin/env bash
# Test the parts of the graphics card driver's layer that need neither a card nor a kernel.
set -euo pipefail

LAYER="$(cd "$(dirname "$0")/.." && pwd)/drivers/nvidia"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
gcc -std=gnu11 -Wall -Werror -g -fsanitize=undefined -fno-sanitize-recover=undefined \
    "$LAYER"/{test,text,memory,check,later}.c -o "$WORK/test"
"$WORK/test"
