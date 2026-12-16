#!/usr/bin/env bash
# Build a reproducible NVMe ext4 image containing static BusyBox and its script.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUSYBOX="$ROOT/build/busybox/busybox"
IMAGE="$ROOT/build/nvme-ext4-busybox.img"
WORK="$(mktemp -d)"
CONTENT="$WORK/content"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -s "$BUSYBOX" ]]; then
    printf 'Missing static BusyBox; run make busybox-fixture first.\n' >&2
    exit 1
fi

mkdir -p "$CONTENT/bin" "$CONTENT/tests"
cp "$BUSYBOX" "$CONTENT/bin/busybox"
chmod 0755 "$CONTENT/bin/busybox"
ln -s busybox "$CONTENT/bin/sh"
printf 'Hello from the Project Assembly ext4 test image.\n' > "$CONTENT/hello.txt"
cat > "$CONTENT/tests/busybox.sh" <<'SCRIPT'
#!/bin/sh
echo PA_BUSYBOX_SCRIPT_BEGIN
test 41 -eq 41 || exit 41
echo PA_BUSYBOX_SCRIPT_TEST_OK
echo PA_BUSYBOX_SCRIPT_DONE
SCRIPT
chmod 0755 "$CONTENT/tests/busybox.sh"
touch -d @1700000000 "$CONTENT/hello.txt" "$CONTENT/bin/busybox" \
    "$CONTENT/tests/busybox.sh" "$CONTENT/bin" "$CONTENT/tests" "$CONTENT"

mkdir -p "$(dirname "$IMAGE")"
truncate -s 16M "$WORK/nvme-ext4-busybox.img"
export E2FSPROGS_FAKE_TIME=1700000000 SOURCE_DATE_EPOCH=1700000000
mkfs.ext4 -q -F -b 4096 -L PA-STAGE5 \
    -U 5041534d-0000-4000-8000-000000000005 \
    -E hash_seed=5041534d-0000-4000-8000-000000000006,root_owner=0:0 \
    -d "$CONTENT" "$WORK/nvme-ext4-busybox.img"

# Pin inode ctimes as mkfs.ext4 -d otherwise uses the wall clock.
for path in /hello.txt /bin/busybox /bin/sh /tests/busybox.sh /bin /tests; do
    debugfs -w -R "set_inode_field $path ctime 20231114221320" \
        "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
done
debugfs -w -R "set_inode_field <2> ctime 20231114221320" \
    "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1

debugfs -R 'stat /bin/busybox' "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
debugfs -R 'stat /tests/busybox.sh' "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
root_stat="$(debugfs -R 'stat <2>' "$WORK/nvme-ext4-busybox.img" 2>/dev/null)"
grep -Eq 'Size:[[:space:]]+4096([[:space:]]|$)' <<< "$root_stat"
grep -Eq 'Links:[[:space:]]+5([[:space:]]|$)' <<< "$root_stat"
grep -Eq 'Blockcount:[[:space:]]+8([[:space:]]|$)' <<< "$root_stat"
[[ "$(stat -c '%s' "$WORK/nvme-ext4-busybox.img")" == "16777216" ]]
install -m 0644 "$WORK/nvme-ext4-busybox.img" "$IMAGE"
printf 'Created %s (%s bytes)\n' "$IMAGE" "$(stat -c '%s' "$IMAGE")"
