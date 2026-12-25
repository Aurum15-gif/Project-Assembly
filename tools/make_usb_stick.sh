#!/usr/bin/env bash
# Make the files for a USB stick that tries the graphics card of the target PC. Copied to an
# empty FAT32 stick, they start Project Rust with its disk in memory, and the screen shows whether
# the network works and what the card's driver and NVIDIA's own nvidia-smi say. Needs `make native-build busybox-fixture`,
# curl, dpkg-deb, e2fsprogs and python3.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# The version of tools/build_nvidia_driver.sh, whose driver takes no other.
VERSION="595.112.07"
PACKAGE="$VERSION-0ubuntu0.26.04.1_amd64.deb"
ADDRESS="http://archive.ubuntu.com/ubuntu/pool/restricted/n/nvidia-graphics-drivers-595"
KEPT="$ROOT/.nvidia-programs/$VERSION"
STICK="$ROOT/build/usb-stick"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for file in build/esp/EFI/BOOT/BOOTX64.EFI build/busybox/busybox build/nvidia.ko; do
    [[ -s "$ROOT/$file" ]] || { printf 'Missing %s; run make native-build busybox-fixture first.\n' "$file" >&2; exit 1; }
done

mkdir -p "$KEPT" "$WORK/packages"
while read -r sum name; do
    file="$KEPT/$name.deb"
    if ! sha256sum --check --status <<< "$sum  $file" 2>/dev/null; then
        curl --fail --silent --show-error --location --retry 3 -o "$file.part" "$ADDRESS/${name}_$PACKAGE"
        sha256sum --check --quiet <<< "$sum  $file.part"
        mv "$file.part" "$file"
    fi
    dpkg-deb --extract "$file" "$WORK/packages"
done <<LIST
bdfbd3cdcc524226207a9a59b68b6dd848fe9d1c0df9e417cf5f20e91d594247 nvidia-utils-595
bae50f40f16210c5215d017ce0194b7ff89ae8b07c17599d58c53c8db07a1c11 libnvidia-compute-595
3aa625c2bbd05382e79c56fb61804094808acf44f0472e1b1f3ec758d900f050 nvidia-firmware-595-$VERSION
LIST

DISK="$WORK/disk"
LIBRARIES="lib/x86_64-linux-gnu"
FIRMWARE="lib/firmware/nvidia/$VERSION"
mkdir -p "$DISK"/{bin,etc,lib64} "$DISK/$LIBRARIES" "$DISK/$FIRMWARE"
cp "$ROOT/build/busybox/busybox" "$WORK/packages/usr/bin/nvidia-smi" "$DISK/bin/"
ln -s busybox "$DISK/bin/sh"
cp "$ROOT/build/nvidia.ko" "$DISK/lib/"
cp "$WORK/packages/$FIRMWARE/gsp_tu10x.bin" "$DISK/$FIRMWARE/"
cp "$WORK/packages/usr/$LIBRARIES/libnvidia-ml.so.$VERSION" "$DISK/$LIBRARIES/libnvidia-ml.so.1"
for library in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1; do
    cp -L "/$LIBRARIES/$library" "$DISK/$LIBRARIES/"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$DISK/lib64/"
ln -s /proc/net/pnp "$DISK/etc/resolv.conf"
# The kernel reads this file at the start.
printf 'Hello from the Project Rust ext4 test image.\n' > "$DISK/hello.txt"
cat > "$DISK/init" <<'SCRIPT'
#!/bin/sh
step() { echo; echo "== $1"; shift; "$@"; code=$?; echo; echo "== result $code"; }
network() {
    for second in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        busybox grep -q nameserver /proc/net/pnp && break
        busybox sleep 1
    done
    busybox ip -4 addr show eth0 | busybox grep inet
    busybox grep nameserver /proc/net/pnp || { echo 'no address: is a cable connected?'; return 1; }
    busybox wget -T 10 -O /page http://example.com && busybox wc -c /page
}
step 'Try the network' network
step 'Load the driver' /bin/busybox insmod /lib/nvidia.ko
step 'Start the card' /bin/nvidia-smi
step 'Ask the card' /bin/nvidia-smi --format=csv \
    --query-gpu=name,vbios_version,memory.total,temperature.gpu,clocks.gr,power.draw
echo
echo '== FINISHED. Please take a photo of the whole screen, then hold the power button to turn off.'
while :; do /bin/busybox sleep 1000; done
SCRIPT
chmod 0755 "$DISK/init"

rm -rf "$STICK" "$STICK.zip"
mkdir -p "$STICK"
cp -r "$ROOT/build/esp/EFI" "$STICK/"
truncate -s 96M "$WORK/disk.img"
mkfs.ext4 -q -F -b 4096 -L PROJECT-RUST -E root_owner=0:0 -d "$DISK" "$WORK/disk.img"
mv "$WORK/disk.img" "$STICK/EFI/PROJECT/DISK.IMG"
(cd "$STICK" && python3 -m zipfile -c "$STICK.zip" EFI)
printf 'Created %s and %s.zip\n' "$STICK" "$STICK"
