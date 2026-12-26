#!/usr/bin/env bash
# Build a reproducible NVMe ext4 image containing static BusyBox and its script.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUSYBOX="$ROOT/build/busybox/busybox"
DRIVER="$ROOT/build/nvidia.ko"
IMAGE="$ROOT/build/nvme-ext4-busybox.img"
WORK="$(mktemp -d)"
CONTENT="$WORK/content"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -s "$BUSYBOX" ]]; then
    printf 'Missing static BusyBox; run make busybox-fixture first.\n' >&2
    exit 1
fi

if [[ ! -s "$DRIVER" ]]; then
    printf 'Missing the graphics card driver; run tools/build_nvidia_driver.sh first.\n' >&2
    exit 1
fi

mkdir -p "$CONTENT/bin" "$CONTENT/tests"
cp "$BUSYBOX" "$CONTENT/bin/busybox"
cp "$DRIVER" "$CONTENT/tests/nvidia.ko"
# Compile from kernel/rust, where rust-toolchain.toml pins the compiler.
(
    cd "$ROOT/kernel/rust"
    for probe in fault sound thread; do
        rustc --edition=2021 --crate-type=bin --target=x86_64-unknown-none \
            -Cpanic=abort -Copt-level=s -Ccodegen-units=1 -Cstrip=symbols \
            -Crelocation-model=static -Clinker=ld.lld -Clink-arg=--image-base=0x400000 \
            "$ROOT/tools/fixtures/${probe}_probe.rs" -o "$CONTENT/tests/$probe"
    done
)
chmod 0755 "$CONTENT/bin" "$CONTENT/tests" "$CONTENT/bin/busybox" \
    "$CONTENT/tests/fault" "$CONTENT/tests/sound" "$CONTENT/tests/thread"
ln -s busybox "$CONTENT/bin/sh"
printf 'Hello from the Project Rust ext4 test image.\n' > "$CONTENT/hello.txt"
# Two large files take no room on the disk, except for their last byte.
for number in 1 2; do
    truncate -s $((200 * 1024 * 1024 - 1)) "$CONTENT/tests/large$number"
    printf $number >> "$CONTENT/tests/large$number"
done
head -c 12288 /dev/zero | tr '\0' a > "$CONTENT/tests/followed"
chmod 0644 "$CONTENT/hello.txt"
cat > "$CONTENT/tests/busybox.sh" <<'SCRIPT'
#!/bin/sh
echo PA_BUSYBOX_SCRIPT_BEGIN
test 41 -eq 41 || exit 41
echo PA_BUSYBOX_SCRIPT_TEST_OK
# Other programs: one by path, one in a pipeline and another script.
/bin/busybox echo PA_BUSYBOX_SCRIPT_EXEC_OK || exit 42
test "$(echo pipe | /bin/busybox cat)" = pipe || exit 43
/tests/child.sh one 'two words'
test $? -eq 7 || exit 44
/tests/missing 2>/dev/null
test $? -eq 127 || exit 45
# Signals: a handler in this shell, and one that ends a sleeping child.
trap 'caught=yes' USR1
kill -USR1 $$
test "$caught" = yes || exit 46
/bin/busybox sleep 60 &
kill $!
wait $!
test $? -eq 143 || exit 47
# Processor exceptions end only the program that caused them.
/tests/fault null
test $? -eq 139 || exit 48
/tests/fault kernel
test $? -eq 139 || exit 49
/tests/fault protection
test $? -eq 139 || exit 50
/tests/fault divide
test $? -eq 136 || exit 51
/tests/fault instruction
test $? -eq 132 || exit 52
/tests/fault blocked
test $? -eq 139 || exit 53
# A handler can repair the cause and continue.
/tests/fault handler || exit 54
/tests/fault memory || exit 55
# Threads: all calls, and three ways in which their process can end.
/tests/thread all
code=$?
test $code -eq 0 || { echo "thread check $code failed"; exit 56; }
/tests/thread Processors
code=$?
test $code -eq 0 || { echo "check $code of threads at the same time failed"; exit 164; }
/tests/thread end
test $? -eq 9 || exit 57
/tests/thread program
test $? -eq 8 || exit 58
/tests/thread leader
test $? -eq 6 || exit 59
/tests/thread many-pipes || exit 62
/tests/thread open-files
code=$?
test $code -eq 0 || { echo "open file check $code failed"; exit 67; }
/tests/thread clock
code=$?
test $code -eq 0 || { echo "alarm check $code failed"; exit 68; }
/tests/thread restrict
code=$?
test $code -eq 0 || { echo "system call filter check $code failed"; exit 109; }
/tests/thread give
code=$?
test $code -eq 0 || { echo "shared file check $code failed"; exit 69; }
/tests/thread watch
code=$?
test $code -eq 0 || { echo "epoll check $code failed"; exit 63; }
/tests/thread notices
code=$?
test $code -eq 0 || { echo "timer and signal check $code failed"; exit 64; }
/tests/thread keep-locks
code=$?
test $code -eq 0 || { echo "file lock check $code failed"; exit 108; }
/tests/thread Semaphores
code=$?
test $code -eq 0 || { echo "semaphore check $code failed"; exit 149; }
/tests/thread browse-another
code=$?
test $code -eq 0 || { echo "ptrace check $code failed"; exit 132; }
/tests/thread quick-drawing
code=$?
test $code -eq 0 || { echo "graphics card check $code failed"; exit 135; }
# The driver of the target PC's graphics card starts, although no such card is here. Other
# files are no drivers, and there can be only one. Its device file comes with it.
test ! -e /dev/nvidiactl || exit 142
/bin/busybox insmod /bin/busybox 2>/dev/null && exit 136
/bin/busybox insmod /tests/nvidia.ko || exit 137
loaded=$(/bin/busybox insmod /tests/nvidia.ko 2>&1) && exit 138
case $loaded in *'File exists'*) ;; *) echo "wrong answer: $loaded"; exit 139 ;; esac
for round in 1 2 3; do
    /tests/thread just-ask-driver
    code=$?
    test $code -eq 0 || { echo "graphics driver check $code failed"; exit 140; }
done
test "$(/bin/busybox stat -c '%t:%T %a' /dev/nvidiactl)" = 'c3:ff 660' || exit 141
test "$(/bin/busybox stat -c '%t:%T %a' /dev/nvidia-modeset)" = 'c3:fe 660' || exit 141
# There is no such card to open.
test ! -e /dev/nvidia0 || exit 143
test "$(/bin/busybox od -An -tu8 -w16 /proc/self/auxv | /bin/busybox tail -n 1 | /bin/busybox tr -s ' ')" = ' 0 0' || exit 133
/bin/busybox grep -q "^Groups:	.* $" /proc/self/status || exit 134
# The shell itself ignores SIGQUIT and handles SIGINT and SIGCHLD.
signals=$(trap '' USR1; trap : USR2; /bin/busybox sh -c 'trap "" HUP; trap : USR2; /bin/busybox grep "^Sig[IC]" /proc/$$/status')
test "$signals" = 'SigIgn:	0000000000000205
SigCgt:	0000000000010802' || { echo "wrong signals: $signals"; exit 163; }
/bin/busybox grep -q '^CapEff:	000001ffffffffff$' /proc/self/status || exit 163
/tests/thread sockets
code=$?
test $code -eq 0 || { echo "socket check $code failed"; exit 65; }
/tests/thread handles
code=$?
test $code -eq 0 || { echo "process handle check $code failed"; exit 104; }
test -S /check.sock && /bin/busybox rm /check.sock && test ! -e /check.sock || exit 66
# The timer interrupts programs that make no system calls.
/tests/thread turns || exit 60
/tests/thread Time
result=$?
test $result -eq 0 || { echo "The kernel's library failed with $result."; exit 159; }
/bin/busybox grep -q '^[^ ]* r-xs .*\[vdso\]$' /proc/self/maps || { /bin/busybox cat /proc/self/maps; exit 159; }
/tests/thread Locks
result=$?
test $result -eq 0 || { echo "Locks with priority inheritance failed with $result."; exit 161; }
/tests/thread Descriptors
result=$?
test $result -eq 0 || { echo "Many descriptors failed with $result."; exit 162; }
/tests/thread Windows
code=$?
test $code -eq 0 || { echo "check for Windows programs $code failed"; exit 153; }
/tests/thread Memory
code=$?
test $code -eq 0 || { echo "check for System V memory $code failed"; exit 155; }
# A program that computes has used processor time, and who waited for it knows.
/bin/busybox time -p /bin/busybox awk 'BEGIN { while (++i < 300000); }' 2> /used || exit 157
/bin/busybox awk '/^user/ { used = $2 } END { exit !(used > 0) }' /used || exit 157
/bin/busybox awk '{ exit !($1 > 0 && $2 >= 0) }' /proc/uptime || exit 157
# The first average comes after five seconds, which a fast computer has not needed so far.
read -r start rest < /proc/uptime
until /bin/busybox awk '{ exit !($1 > 0 && $1 < 9 && $4 ~ /^[1-9][0-9]*\/[1-9]/ && $5 > 1) }' /proc/loadavg; do
    read -r now rest < /proc/uptime
    [ $((${now%.*} - ${start%.*})) -lt 20 ] || exit 158
done
/bin/busybox awk '/^cpu / { exit !($2 > 0) }' /proc/stat || exit 157
/bin/busybox awk '{ exit !($16 > 0) }' /proc/self/stat && exit 157
/bin/busybox awk '{ exit !($16 > 0) }' /proc/$$/stat || exit 157
/bin/busybox rm /used
/tests/thread Follow
code=$?
test $code -eq 0 || { echo "check for mapped files $code failed"; exit 156; }
/tests/thread 32-bit
code=$?
test $code -eq 0 || { echo "check for 32-bit programs $code failed"; exit 154; }
/tests/thread forever &
/bin/busybox sleep 1
kill $!
wait $!
test $? -eq 143 || exit 61
# A program with another root finds nothing outside of it.
/tests/thread views
code=$?
test $code -eq 0 || { echo "directory check $code failed"; exit 110; }
/bin/busybox mkdir /jail && /bin/busybox cp /bin/busybox /jail/ || exit 111
/bin/busybox chroot /jail /busybox test -x /busybox -a ! -e /bin -a ! -e ../tests -a ! -e /proc/self -a ! -e /dev/null || exit 112
/bin/busybox rm -r /jail || exit 113
test "$(cd /proc/self/task && cd ../../../dev/input && pwd -P && /bin/busybox ls)" = '/dev/input
event0
event1' || exit 114
# Sound, which QEMU records.
/tests/sound
code=$?
test $code -eq 0 || { echo "sound check $code failed"; exit 116; }
# The screen: the test looks at the picture before it presses the key.
/tests/thread draw
code=$?
test $code -eq 0 || { echo "screen check $code failed"; exit 73; }
list() { set -- $(/bin/busybox ls "$1"); echo "$*"; }
# An ordinary user hides the computer from a program.
/tests/thread users
code=$?
test $code -eq 0 || { echo "namespace check $code failed"; exit 115; }
test "$(/bin/busybox cat /proc/self/uid_map /proc/self/setgroups | /bin/busybox tr -s ' ')" = ' 0 0 4294967295
allow' || exit 116
# Programs start themselves again, and look at each of their descriptors.
test "$(/bin/busybox sh -c 'exec -a busybox /proc/self/exe echo again')" = again || exit 119
test "$(echo | /bin/busybox stat -L -c %F /proc/self/fd/0)" = fifo || exit 120
test "$(ulimit -n 20; /bin/busybox sh -c 'ulimit -n; ulimit -n 3; true < /init && echo open' 2> /dev/null)" = 20 || exit 121
# The other limits, random numbers as text, and the group of the process.
( cd /proc/sys && test "$(/bin/busybox cat vm/max_map_count vm/overcommit_memory vm/mmap_min_addr kernel/cap_last_cap kernel/randomize_va_space fs/nr_open fs/file-max | /bin/busybox tr '\n' ' ')" = '2147483647 1 65536 40 0 4096 4194304 ' ) || exit 160
uuid=/proc/sys/kernel/random/uuid boot=/proc/sys/kernel/random/boot_id
/bin/busybox grep -qE '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' $boot || { /bin/busybox cat $boot; exit 160; }
test "$(/bin/busybox cat $boot)" = "$(/bin/busybox cat $boot)" || exit 160
test "$(/bin/busybox cat $uuid)" != "$(/bin/busybox cat $uuid)" || exit 160
test "$(/bin/busybox cat /proc/self/cgroup)" = 0::/ || exit 160
# Every processor is in /proc and /sys, with the same core in both.
( cd /sys/devices/system/cpu && test "$(echo cpu*/)" = "$(/bin/busybox sed -n 's/^processor.*: \(.*\)/cpu\1\//p' /proc/cpuinfo | /bin/busybox xargs /bin/busybox echo)" &&
    test "$(/bin/busybox cat cpu*/topology/core_id)" = "$(/bin/busybox sed -n 's/^core id.*: //p' /proc/cpuinfo)" &&
    test "$(/bin/busybox cat cpu0/topology/package_cpus_list)" = "$(/bin/busybox cat online)" &&
    if test -d cpu0/cache; then test "$(/bin/busybox cat cpu0/cache/index0/level)" = 1; fi ) || exit 165
# The limits of inotify, and how soon a program should end when memory runs out.
test "$(/bin/busybox cat /proc/sys/fs/inotify/max_user_watches)" = 256 || exit 127
test "$(/bin/busybox cat /proc/version)" = "$(/bin/busybox uname -s) version $(/bin/busybox uname -rv)" || exit 150
test "$(/bin/busybox cat /proc/sys/kernel/hostname /proc/sys/kernel/ostype)" = "$(/bin/busybox uname -n)
Linux" || exit 150
test "$(cd /proc/sys/fs/inotify && /bin/busybox pwd -P && list ..)" = '/proc/sys/fs/inotify
file-max inotify nr_open pipe-max-size' || exit 128
test "$(/bin/busybox sh -c 'echo -5 > /proc/$$/oom_score_adj; /bin/busybox cat /proc/self/oom_score_adj')" = -5 || exit 129
test "$(/bin/busybox cat /proc/$$/oom_score_adj)" = 0 || exit 130
echo 1001 2>/dev/null > /proc/$$/oom_score_adj && exit 131
test "$(list /proc/self/ns)" = 'ipc mnt net pid user uts' || exit 117
test "$(/bin/busybox readlink /proc/self/ns/user)" = 'user:[4026531837]' || exit 118
# Programs find the devices by listing directories.
test "$(list /dev/input)" = 'event0 event1' || exit 74
test "$(list /dev/dri/)" = 'card0 renderD128' || exit 75
test -d /dev/input && test ! -e /dev/input/event7 || exit 76
case " $(list /dev) " in *' console dri full input null '*) ;; *) echo "wrong /dev: $(list /dev)"; exit 77 ;; esac
# They look up what a device is in /sys, which is full of links.
card=/sys/devices/platform/simple-framebuffer.0/drm/card0
test "$(list /sys)" = 'bus class dev devices' || { echo "wrong /sys: $(list /sys)"; exit 81; }
test "$(list /sys/class/input)" = 'event0 event1 input0 input1' || exit 82
test "$(/bin/busybox readlink /sys/dev/char/226:0)" = ../../devices/platform/simple-framebuffer.0/drm/card0 || exit 83
test "$(/bin/busybox readlink -f /sys/class/drm/card0)" = $card || exit 84
test "$(/bin/busybox cat /sys/class/drm/card0/device/drm/card0/dev)" = 226:0 || exit 85
test "$(/bin/busybox cat /sys/class/input/event0/device/name)" = 'USB keyboard' || exit 86
test -L /sys/class/drm/card0 && test -d /sys/class/drm/card0 && test -r $card/uevent || exit 87
test ! -e /sys/class/input/event2 && test ! -e /sys/none || exit 88
(echo x > $card/uevent) 2>/dev/null && exit 89
# The filesystem types tell /sys from the disk. Paths can start at the root.
test "$(/bin/busybox stat -f -c %t /sys/class)" = 62656572 || exit 90
test "$(/bin/busybox stat -f -c %t /hello.txt)" = ef53 || exit 91
test "$(cd / && /bin/busybox cat sys/class/drm/card0/dev)" = 226:0 || exit 92
(echo change > /sys/class/drm/card0/dev) 2>/dev/null && exit 93
test "$(/bin/busybox cat /sys/class/input/event1/device/capabilities/rel)" = 103 || exit 94
# Files get long although others grow between them, and keep what is in them.
/bin/busybox seq 1 600000 > /part
size=$(/bin/busybox stat -c %s /part)
for number in 0 1 2 3 4 5 6 7 8 9; do
    /bin/busybox cat /part >> /long && echo $number >> /short || exit 106
done
for number in 0 4 9; do
    /bin/busybox dd if=/long of=/again bs=$size skip=$number count=1 2>/dev/null
    /bin/busybox cmp /part /again || exit 107
done
/bin/busybox rm /part /long /short /again
# The network gives an address and names its name server.
for second in 1 2 3 4 5 6 7 8 9 10; do
    /bin/busybox grep -qx 'nameserver 10.0.2.3' /proc/net/pnp && break
    /bin/busybox sleep 1
done
/bin/busybox grep -qx 'nameserver 10.0.2.3' /proc/net/pnp || exit 105
# A list tells who listens, and the number of the socket leads to the process.
/bin/busybox nc -l -p 4711 -s 127.0.0.1 -e /bin/busybox true &
server=$!
for try in 1 2 3 4 5 6 7 8 9 10; do
    socket=$(/bin/busybox awk '$2 == "0100007F:1267" && $4 == "0A" { print $10 }' /proc/net/tcp)
    test -n "$socket" && break
    /bin/busybox usleep 100000
done
test -n "$socket" || { echo "no server: $(/bin/busybox cat /proc/net/tcp)"; exit 151; }
/bin/busybox netstat -lnt 2>/dev/null | /bin/busybox grep -q '^tcp .* 127.0.0.1:4711  *0.0.0.0:\*  *LISTEN' || { echo "wrong list: $(/bin/busybox netstat -lnt)"; exit 151; }
found=
for file in /proc/$server/fd/*; do
    test "$(/bin/busybox readlink $file)" = "socket:[$socket]" && found=$(/bin/busybox stat -L -c %i $file)
done
test "$found" = "$socket" || { echo "socket $socket is not $found: $(/bin/busybox ls -l /proc/$server/fd)"; exit 151; }
/bin/busybox nc 127.0.0.1 4711 < /dev/null
wait $server
/bin/busybox grep -q ':1267 .* 0A ' /proc/net/tcp && { echo "the server is still there: $(/bin/busybox cat /proc/net/tcp)"; exit 151; }
# Whoever opens a named pipe waits for the other side, and a signal ends the wait.
/bin/busybox mkdir /pipes || exit 152
for pipe in /pipes/one /two; do
    /bin/busybox mkfifo $pipe || exit 152
    test "$(/bin/busybox stat -c %F $pipe)" = fifo || exit 152
    /bin/busybox cat $pipe > /pipes/told &
    reader=$!
    /bin/busybox usleep 50000
    echo "through $pipe" > $pipe
    wait $reader
    test "$(/bin/busybox cat /pipes/told)" = "through $pipe" || exit 152
    { echo first; echo second; } > $pipe &
    /bin/busybox usleep 50000
    test "$(/bin/busybox cat $pipe)" = "first
second" || exit 152
    /bin/busybox timeout 1 /bin/busybox cat $pipe && exit 152
    sync
    /bin/busybox rm $pipe /pipes/told || exit 152
done
/bin/busybox rmdir /pipes || exit 152
# Programs learn about the card over a netlink socket and with ioctl.
card=$(echo $(/bin/busybox ip addr show dev eth0))
case "$card" in
    *'UP,LOWER_UP> mtu 1500 link/ether '*' inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0') ;;
    *) echo "wrong card: $card"; exit 122 ;;
esac
way=$(echo $(/bin/busybox ip route))
test "$way" = 'default via 10.0.2.2 dev eth0 src 10.0.2.15 10.0.2.0/24 dev eth0 scope link src 10.0.2.15' || { echo "wrong routes: $way"; exit 123; }
way=$(echo $(/bin/busybox ip route get 1.1.1.1))
test "$way" = '1.1.1.1 via 10.0.2.2 dev eth0 src 10.0.2.15' || { echo "wrong route: $way"; exit 124; }
/bin/busybox ip addr add 10.0.2.16/24 dev eth0 2>/dev/null && exit 125
card=$(echo $(/bin/busybox ifconfig 2>/dev/null))
case "$card" in
    eth0*'inet addr:10.0.2.15 Bcast:10.0.2.255 Mask:255.255.255.0 '*' lo '*'inet addr:127.0.0.1 '*) ;;
    *) echo "wrong interfaces: $card"; exit 126 ;;
esac
# News about devices reach programs that listen.
/tests/thread input-news
code=$?
test $code -eq 0 || { echo "device news check $code failed"; exit 95; }
/bin/busybox uevent /bin/sh -c 'echo "$ACTION $SUBSYSTEM $DEVNAME" > /news' &
listener=$!
/bin/busybox sleep 1
echo change > /sys/class/drm/card0/uevent || exit 96
/bin/busybox sleep 1
kill $listener
wait $listener
test "$(/bin/busybox cat /news)" = 'change drm dri/card0' || { echo "wrong news: $(/bin/busybox cat /news)"; exit 97; }
/bin/busybox rm /news
# Two programs that append do not overwrite each other.
(echo one >> /log; echo two) >> /log && echo three >> /log || exit 98
test "$(/bin/busybox tr '\n' ' ' < /log)" = 'one two three ' || { echo "wrong log: $(/bin/busybox cat /log)"; exit 99; }
/bin/busybox rm /log
# A program that watches a directory hears of everything that happens there.
/bin/busybox mkdir /watched || exit 100
/bin/busybox inotifyd - /watched:nwmydD > /seen &
listener=$!
/bin/busybox sleep 1
echo text > /watched/a && /bin/busybox mv /watched/a /watched/b || exit 101
/bin/busybox rm /watched/b && /bin/busybox rmdir /watched || exit 102
/bin/busybox sleep 1
kill $listener 2>/dev/null
wait $listener
seen='n /watched a w /watched a m /watched a y /watched b d /watched b D /watched x /watched '
test "$(/bin/busybox tr '\t\n' '  ' < /seen)" = "$seen" || { echo "wrong events: $(/bin/busybox cat /seen)"; exit 103; }
/bin/busybox rm /seen
# A directory on the disk keeps its files and shows the devices too.
/bin/busybox mkdir /dev && echo text > /dev/file || exit 78
case " $(list /dev) " in *' console dri file full input null '*) ;; *) echo "wrong /dev: $(list /dev)"; exit 79 ;; esac
/bin/busybox rm /dev/file && /bin/busybox rmdir /dev || exit 80
# A container: its own view of the files, which nobody else sees.
/bin/busybox mkdir /proc /sys /dev /base || exit 144
/bin/busybox unshare -m /bin/busybox sh /tests/container
code=$?
test $code -eq 0 || { echo "container check $code failed"; exit 145; }
test -z "$(list /base)" && test -e /tests/container && test ! -e /bin/new || exit 146
/bin/busybox grep -q '^/dev/root / ext4 ' /proc/mounts || exit 147
/bin/busybox rmdir /proc /sys /dev /base || exit 148
# Input: the test presses the A key, whose number is 30.
test -c /dev/input/event1 && test ! -e /dev/input/event2 || exit 70
exec 3</dev/input/event0 || exit 71
echo PA_BUSYBOX_WAITS_FOR_KEY
set -- $(/bin/busybox dd bs=24 count=1 <&3 2>/dev/null | /bin/busybox od -An -v -tu2 -j16)
test "$*" = '1 30 1 0' || { echo "wrong key event: $*"; exit 72; }
exec 3<&-
echo PA_BUSYBOX_SCRIPT_DONE
SCRIPT
cat > "$CONTENT/tests/container" <<'CONTAINER'
b=/bin/busybox
own=$($b readlink /proc/self/ns/mnt)
test "$own" != 'mnt:[4026531832]' || exit 1
$b mount -t tmpfs -o nodev,mode=755 tmpfs /base || exit 2
cd /base && $b mkdir new old new/bin new/dev new/proc new/sys new/tmp || exit 3
$b mount -o bind new new || exit 4
$b pivot_root /base old && cd / || exit 5
b=/old/bin/busybox
$b mount -o bind /old/bin new/bin || exit 6
$b mount -o remount,bind,ro none new/bin || exit 7
# The same directory at two places: a descriptor knows which one it is.
exec 3</old/bin 4</new/bin
test "$($b readlink /old/proc/self/fd/3) $($b readlink /old/proc/self/fd/4)" = "/old/bin /new/bin" || exit 14
test -x /old/proc/self/fd/4/busybox && ! $b touch /old/proc/self/fd/4/x 2>/old/dev/null || exit 15
exec 3<&- 4<&-
$b mount -o bind /old/dev new/dev || exit 8
$b mount -t proc proc new/proc || exit 9
$b mount -t sysfs sysfs new/sys || exit 10
$b mount -t tmpfs tmpfs new/tmp || exit 11
$b umount /old 2>/old/dev/null && exit 12
$b umount -l /old || exit 13
exec /new/bin/busybox sh -c '
    b=/bin/busybox
    cd /new && /new$b pivot_root . . && $b umount -l . || exit 20
    cd / && test "$($b pwd -P; $b ls | $b tr "\\n" " ")" = "/
bin dev proc sys tmp " || exit 21
    (echo x > /bin/new) 2>/dev/null && exit 22
    echo x > /tmp/a && $b cat /tmp/a > /dev/null || exit 23
    test -d /proc/self/fd && test "$($b cat /sys/class/input/event0/device/name)" = "USB keyboard" || exit 24
    test "$(cd /tmp && $b readlink /proc/self/cwd)" = /tmp || exit 25
    test "$($b cut -d " " -f 1-4 /proc/self/mounts)" = "tmpfs / tmpfs rw,nodev,relatime
/dev/root /bin ext4 ro,relatime
devtmpfs /dev devtmpfs rw,relatime
proc /proc proc rw,relatime
sysfs /sys sysfs rw,relatime
tmpfs /tmp tmpfs rw,relatime" || { $b cat /proc/self/mountinfo; exit 26; }
    $b grep -q " 0:0 /bin /bin ro,relatime - ext4 /dev/root rw$" /proc/self/mountinfo || exit 27
'
CONTAINER
cat > "$CONTENT/tests/child.sh" <<'SCRIPT'
#!/bin/sh -e
test "$0" = /tests/child.sh
test "$2" = 'two words'
exit 7
SCRIPT
chmod 0755 "$CONTENT/tests/busybox.sh" "$CONTENT/tests/child.sh"
# The kernel starts /init; its #!/bin/sh line runs the script under BusyBox ash.
ln -s tests/busybox.sh "$CONTENT/init"
touch -h -d @1700000000 "$CONTENT/init"
touch -d @1700000000 "$CONTENT/hello.txt" "$CONTENT/bin/busybox" \
    "$CONTENT/tests/busybox.sh" "$CONTENT/tests/child.sh" "$CONTENT/tests/fault" \
    "$CONTENT/tests/thread" "$CONTENT/tests/nvidia.ko" "$CONTENT/tests/container" \
    "$CONTENT/bin" "$CONTENT/tests" "$CONTENT"

mkdir -p "$(dirname "$IMAGE")"
truncate -s 24M "$WORK/nvme-ext4-busybox.img"
export E2FSPROGS_FAKE_TIME=1700000000 SOURCE_DATE_EPOCH=1700000000
mkfs.ext4 -q -F -b 4096 -L PA-STAGE5 \
    -U 5041534d-0000-4000-8000-000000000005 \
    -E hash_seed=5041534d-0000-4000-8000-000000000006,root_owner=0:0 \
    -d "$CONTENT" "$WORK/nvme-ext4-busybox.img"

# mkfs.ext4 -d copies the build user's uid/gid and wall-clock ctime.
# Set ownership inside the disposable image, including the symlink itself.
for path in /hello.txt /bin/busybox /bin/sh /tests/busybox.sh /tests/child.sh /tests/fault /tests/thread /tests/nvidia.ko /tests/container /init /bin /tests; do
    for field in "uid 0" "gid 0" "ctime 20231114221320"; do
        debugfs -w -R "set_inode_field $path $field" \
            "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
    done
done
debugfs -w -R "set_inode_field <2> ctime 20231114221320" \
    "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1

debugfs -R 'stat /bin/busybox' "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
debugfs -R 'stat /tests/busybox.sh' "$WORK/nvme-ext4-busybox.img" >/dev/null 2>&1
init_stat="$(debugfs -R 'stat /init' "$WORK/nvme-ext4-busybox.img" 2>/dev/null)"
grep -Eq 'Type:[[:space:]]+symlink' <<< "$init_stat"
grep -Eq 'Fast link dest:[[:space:]]+"tests/busybox.sh"' <<< "$init_stat"
hello_stat="$(debugfs -R 'stat /hello.txt' "$WORK/nvme-ext4-busybox.img" 2>/dev/null)"
grep -Eq 'Mode:[[:space:]]+0644([[:space:]]|$)' <<< "$hello_stat"
grep -Eq 'User:[[:space:]]+0[[:space:]]+Group:[[:space:]]+0([[:space:]]|$)' <<< "$hello_stat"
root_stat="$(debugfs -R 'stat <2>' "$WORK/nvme-ext4-busybox.img" 2>/dev/null)"
grep -Eq 'Size:[[:space:]]+4096([[:space:]]|$)' <<< "$root_stat"
grep -Eq 'Links:[[:space:]]+5([[:space:]]|$)' <<< "$root_stat"
grep -Eq 'Blockcount:[[:space:]]+8([[:space:]]|$)' <<< "$root_stat"
[[ "$(stat -c '%s' "$WORK/nvme-ext4-busybox.img")" == "25165824" ]]
install -m 0644 "$WORK/nvme-ext4-busybox.img" "$IMAGE"
printf 'Created %s (%s bytes)\n' "$IMAGE" "$(stat -c '%s' "$IMAGE")"
