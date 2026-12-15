#!/usr/bin/env bash
# Regenerate tools/fixtures/nvme-ext4.img.gz: the 16 MiB ext4 filesystem the
# QEMU boot test attaches as the NVMe namespace. Reproducible: fixed UUID,
# hash seed, timestamps, and gzip without a name/mtime header.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/content"
printf 'Hello from the Project Assembly ext4 test image.\n' > "$work/content/hello.txt"
touch -d @1700000000 "$work/content/hello.txt" "$work/content"
truncate -s 16M "$work/nvme-ext4.img"
export E2FSPROGS_FAKE_TIME=1700000000 SOURCE_DATE_EPOCH=1700000000
mkfs.ext4 -q -F -b 4096 -L PA-STAGE5 \
    -U 5041534d-0000-4000-8000-000000000005 \
    -E hash_seed=5041534d-0000-4000-8000-000000000006,root_owner=0:0 \
    -d "$work/content" "$work/nvme-ext4.img"
# mke2fs -d stamps copied inodes' ctime with the wall clock; pin it.
debugfs -w -R "set_inode_field /hello.txt ctime 20231114221320" "$work/nvme-ext4.img" >/dev/null 2>&1
gzip -9 -n -c "$work/nvme-ext4.img" > "$root/tools/fixtures/nvme-ext4.img.gz"
