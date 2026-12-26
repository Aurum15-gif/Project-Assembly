#!/usr/bin/env bash
# Make the files for a USB stick that tries the graphics card of the target PC. Copied to an
# empty FAT32 stick, they start Project Rust with its disk in memory. The screen shows whether
# the network works, what NVIDIA's nvidia-smi says, and whether the card draws a picture with
# NVIDIA's Vulkan library. In between, the card shows colored bars on the whole monitor. Needs `make native-build busybox-fixture`, curl, dpkg-deb, e2fsprogs,
# rustc and python3.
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
fetch() { # sum, kept file, address
    if ! sha256sum --check --status <<< "$1  $2" 2>/dev/null; then
        curl --fail --silent --show-error --location --retry 3 -o "$2.part" "$3"
        sha256sum --check --quiet <<< "$1  $2.part"
        mv "$2.part" "$2"
    fi
    dpkg-deb --extract "$2" "$WORK/packages"
}
while read -r sum name; do
    fetch "$sum" "$KEPT/$name.deb" "$ADDRESS/${name}_$PACKAGE"
done <<LIST
bdfbd3cdcc524226207a9a59b68b6dd848fe9d1c0df9e417cf5f20e91d594247 nvidia-utils-595
bae50f40f16210c5215d017ce0194b7ff89ae8b07c17599d58c53c8db07a1c11 libnvidia-compute-595
461bbf67379553b6b410b0152fbefa7e5bbdf9cd309d96e91df90ea046a7f1e0 libnvidia-gl-595
3aa625c2bbd05382e79c56fb61804094808acf44f0472e1b1f3ec758d900f050 nvidia-firmware-595-$VERSION
LIST
# The Vulkan loader, and what NVIDIA's library needs even without windows. It finds the card
# through libEGL.
while read -r sum path; do
    fetch "$sum" "$KEPT/$(basename "$path")" "http://archive.ubuntu.com/ubuntu/pool/$path"
done <<LIST
ccf4fe8f4461442f27ea2494c7ae650b60bd396fec2688b0c44a27d66a222f74 main/v/vulkan-loader/libvulkan1_1.3.275.0-1build1_amd64.deb
9102f73477081a9a57994c80587ca9760341f644ed51bdfa46f2248083d418b3 main/libx/libx11/libx11-6_1.8.7-1ubuntu0.1_amd64.deb
45783969a9ece9d7b7b733b8c60981584c53c6bc5ee3b42d295d2f80d1285679 main/libx/libxext/libxext6_1.3.4-1build2_amd64.deb
e1c6611d11ad7398326f1bf028afc34c3b14c51d917a3426b966ed4b9687fa58 main/libx/libxcb/libxcb1_1.15-1ubuntu2_amd64.deb
e40d29f1d1a62393bacaedebe0da3d9006084152a9f7e5e029293f08ce1c5c80 main/libx/libxau/libxau6_1.0.9-1build6_amd64.deb
bcd336fce11ce2a45f34d0f95e6980af22529f22147e8f98c156e5cee8ee42bb main/libx/libxdmcp/libxdmcp6_1.1.3-0ubuntu6_amd64.deb
f3857b0863ac5cfd4263e9bf6cfb1d4be88d5321e4070d5bc2b62b0949e6c86f main/libb/libbsd/libbsd0_0.12.1-1build1.1_amd64.deb
e5ba01d3c41f256aaf57ec59aa0554857162e3e7f97cdfbff1ed2c0e8d720ee7 main/libm/libmd/libmd0_1.1.0-2build1.1_amd64.deb
e549f7776216f7bd3b1c216729fb40a97a562e2eb7c563cde632b4931f9a4e57 main/libg/libglvnd/libegl1_1.7.0-1build1_amd64.deb
33f5e07c74f73c2bfb44086ae0f9e6da52acd6c104d30ffe8fd768d8253d5e82 main/libg/libglvnd/libglvnd0_1.7.0-1build1_amd64.deb
LIST

DISK="$WORK/disk"
LIBRARIES="lib/x86_64-linux-gnu"
FIRMWARE="lib/firmware/nvidia/$VERSION"
mkdir -p "$DISK"/{bin,etc/vulkan/icd.d,etc/glvnd/egl_vendor.d,lib64,tmp} "$DISK/$LIBRARIES" "$DISK/$FIRMWARE"
cp "$ROOT/build/busybox/busybox" "$WORK/packages/usr/bin/nvidia-smi" "$DISK/bin/"
ln -s busybox "$DISK/bin/sh"
cp "$ROOT/build/nvidia.ko" "$DISK/lib/"
cp "$WORK/packages/$FIRMWARE/gsp_tu10x.bin" "$DISK/$FIRMWARE/"
cp "$WORK/packages/usr/$LIBRARIES/libnvidia-ml.so.$VERSION" "$DISK/$LIBRARIES/libnvidia-ml.so.1"
for library in {GLX,EGL}_nvidia nvidia-{glcore,eglcore,glsi,glvkspirv,gpucomp,rtcore,tls}; do
    cp "$WORK/packages/usr/$LIBRARIES/lib$library.so.$VERSION" "$DISK/$LIBRARIES/"
done
for library in {GLX,EGL}_nvidia; do
    ln -s "lib$library.so.$VERSION" "$DISK/$LIBRARIES/lib$library.so.0"
done
cp "$WORK/packages/usr/share/vulkan/icd.d/nvidia_icd.json" "$DISK/etc/vulkan/icd.d/"
cp "$WORK/packages/usr/share/glvnd/egl_vendor.d/10_nvidia.json" "$DISK/etc/glvnd/egl_vendor.d/"
cp -P "$WORK/packages/usr/$LIBRARIES"/lib{vulkan,EGL,GLdispatch,X11,Xext,xcb,Xau,Xdmcp,bsd,md}.so.* "$DISK/$LIBRARIES/"
rustc --edition=2021 -O -Dwarnings "$ROOT/tools/fixtures/vulkan_probe.rs" -o "$DISK/bin/vulkan"
rustc --edition=2021 -O -Dwarnings -C panic=abort --crate-type=cdylib "$ROOT/tools/fixtures/request_log.rs" -o "$DISK/lib/request_log.so"
for library in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1; do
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
step 'Ask the card' /bin/nvidia-smi --format=csv --query-gpu=name,memory.total,temperature.gpu,power.draw
export LD_PRELOAD=/lib/request_log.so VK_LOADER_DEBUG=error HOME=/tmp
step 'Draw with Vulkan' /bin/vulkan
step 'Show pictures on the monitor' /bin/vulkan show
step 'Show them again' /bin/vulkan show
unset LD_PRELOAD
step 'Ask the card once more' /bin/nvidia-smi --format=csv,noheader --query-gpu=name,memory.used,temperature.gpu,clocks.gr
echo
echo "Programs run on $(/bin/busybox grep -c '^processor' /proc/cpuinfo) processors."
echo '== FINISHED. Please take a photo of the whole screen, then hold the power button to turn off.'
while :; do /bin/busybox sleep 1000; done
SCRIPT
chmod 0755 "$DISK/init"

rm -rf "$STICK" "$STICK.zip"
mkdir -p "$STICK"
cp -r "$ROOT/build/esp/EFI" "$STICK/"
truncate -s 320M "$WORK/disk.img"
mkfs.ext4 -q -F -b 4096 -L PROJECT-RUST -E root_owner=0:0 -d "$DISK" "$WORK/disk.img"
mv "$WORK/disk.img" "$STICK/EFI/PROJECT/DISK.IMG"
(cd "$STICK" && python3 -m zipfile -c "$STICK.zip" EFI)
printf 'Created %s and %s.zip\n' "$STICK" "$STICK"
