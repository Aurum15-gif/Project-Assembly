# Device lookup in `/sys`, and `/proc`

`kernel/rust/src/syscall/system_files.rs` shows the devices the way Linux does,
so that libudev and libdrm find them. It always comes before a directory `/sys`
on the disk. Nothing in it can be changed; root can write to the `uevent` files.

- `devices/platform/simple-framebuffer.0/drm/card0` is the screen, as Linux calls
  a frame buffer of the firmware. It is there when `/dev/dri/card0` is.
- `devices/virtual/input/input0/event0` is the first keyboard or mouse, and so on.
  The place in the USB tree is not shown.
- `devices/virtual/sound/card0` is the sound card with `controlC0`, `pcmC0D0p` and `pcmC0D0c`, as
  long as `/dev/snd` has them.
- `devices/pci0000:00/0000:00:02.0/drm/renderD128` is a graphics card that draws for programs, if
  there is one, with its real place on the bus. The files `vendor`, `device`, `subsystem_vendor`,
  `subsystem_device`, `revision`, `class` and `uevent` say what it is. `bus/pci/devices` has a link to it.
- `class/drm`, `class/input`, `class/sound`, `bus/platform/devices` and `dev/char` have links to
  these. Every device has a `uevent` file and a link `subsystem`; `device` leads
  one step up.

`input0/capabilities` and `properties` tell what a keyboard or mouse can send, in
the format of Linux. `modalias`, `phys` and `uniq` are not shown.

Not shown: the connectors of the screen, and all other hardware.

## News about devices

Netlink sockets of the family `NETLINK_KOBJECT_UEVENT`
(`kernel/rust/src/syscall/sockets.rs`) carry news about devices. Those of
`NETLINK_ROUTE` are about the network ([NETWORK.md](NETWORK.md)); the other netlink
families do not exist. When root writes an action such as `add` or `change` to a
`uevent` file, optionally with a UUID and further facts, the kernel sends the
message that Linux sends to group 1. That is how the udev service learns about
devices that were there before it. A keyboard, mouse or sound card
that is plugged in or pulled out later is announced on its own, without a UUID.

Programs run by root can send to groups and to single sockets, as the udev service
does. Each socket holds 16 KiB; when a message does not fit, the listener gets
`ENOBUFS` once. A filter (`SO_ATTACH_FILTER`, classic BPF, at most 512 steps,
`packet_filter.rs`) can drop or shorten messages; it cannot ask for facts outside
the message.

`statfs` and `fstatfs` tell `/sys`, `/proc`, `/dev` and the disk apart, which libudev
checks. For the disk they read the free space from its superblock.

A path like `sys/class` works from the root directory and from descriptors of it.
The working directory can be in `/sys`, `/proc`, `/dev/input`, `/dev/dri` or `/dev/snd`, and
`..` leads back to the disk.
A link on the disk may lead to a file or directory in `/sys`, `/dev` or `/proc`,
if it is the last part of the path and holds an absolute path.
This is looked up only after the disk did not find a path, so only paths that do
not exist take longer: the disk is asked a second time.

A path can go on behind a link to an open directory, as in `/proc/self/fd/5/name` or
`/proc/self/root/name`, if that directory is on the disk and what follows does not lead to
`/sys`, `/proc` or `/dev`.

Descriptors opened with `O_PATH` exist for everything on the disk, for devices
and for everything in `/sys` and `/proc`; they give no right to read.

## Programs and the computer in `/proc`

`kernel/rust/src/syscall/proc_files.rs` makes up `/proc` in the format of Linux. It
is always there. Only the maps of a namespace of users and `oom_score_adj` can be
written.

- `/proc/PID` and `/proc/PID/task/TID` have `auxv`, `cgroup`, `cmdline`, `comm`, `cwd`, `environ`,
  `exe`, `fd`, `fdinfo`, `maps`, `mem`, `mountinfo`, `mounts`, `ns`, `oom_score_adj`, `root`, `stat`, `statm` and `status`,
  and `uid_map`, `gid_map` and `setgroups` ([PROGRAMS.md](PROGRAMS.md)).
  `status` also has the signals that wait, are blocked, ignored or handled, and the capabilities.
  `self` and `thread-self` lead to those of the caller.
- `mounts` and `mountinfo` show the private view of the files of the program that reads them,
  if it has one.
- `cpuinfo`, `filesystems`, `loadavg`, `meminfo`, `stat`, `uptime` and `version` are about the
  whole computer. `cpuinfo` and `stat` show each processor that runs programs, and
  `online`, `possible` and `present` in `/sys/devices/system/cpu` list them. There, `cpuN` tells
  with which others each one shares its core (`topology`) and each of its caches (`cache`).
- `stat` and `uptime` also tell how long programs ran and how long there was nothing to do.
  The processor time of a program or thread is in its own `stat`, and `times`, `getrusage` and
  `wait4` tell it as well. `clock_gettime` tells that of any process and of the threads of the own one. Time in the kernel counts as the program's own: to tell the two
  apart would make every system call slower.
- `loadavg` and `sysinfo` tell how many threads could run or waited for the disk, on average. The
  kernel counts them once in five seconds (`process/load.rs`).
- `net` has the name servers ([NETWORK.md](NETWORK.md)).
- `sys/fs/inotify` has the limits of `inotify`. They hold for all programs together and
  cannot be changed. `sys/kernel` has `overflowuid` and `overflowgid`, 65534, and what `uname`
  tells: `ostype`, `osrelease`, `version`, `hostname` and `domainname`. Other limits are
  `pid_max`, `threads-max`, `ngroups_max` and `cap_last_cap` there, `file-max`, `nr_open` and `pipe-max-size` in `sys/fs`,
  `sys/user/max_user_namespaces`, and `max_map_count` and `mmap_min_addr` in `sys/vm`.
  `randomize_va_space` is 0, because programs are always at the same addresses, and
  `overcommit_memory` is 1, because memory is given out when it is used, whatever was promised.
  `sys/kernel/random/boot_id` is a random number that stays until the computer restarts, and
  `uuid` a new one at each read. Nothing else in `sys` exists yet, and nothing there can be written.
- `/proc/PID/cgroup` says that every program is in the only group of processes, `0::/`. `/sys/fs/cgroup` does not exist.

`oom_score_adj` says how soon a program should end when memory runs out, from -1000 to
1000. New processes inherit it, and only `CAP_SYS_RESOURCE` allows a lower number than
the last that was set with that right. It has no effect, because the kernel ends no program for memory.

Only the same user, without fewer rights and in the same namespace, and programs with
`CAP_SYS_PTRACE` can see the memory (`mem`, which cannot be written), environment, open files, namespaces and
directories of a program. Processor time is always zero there.
`maps` can also show ranges without any rights that the program did not ask for.
`fdinfo` has only `pos` and `flags`. The links `exe`, `cwd`, `root` and those in `fd` lead to the open file itself, even
when its name is gone; a path cannot go on behind them, as in
`/proc/self/cwd/file`.

## Latency

Programs look devices up when they start, not while they draw or read input. Any
other absolute path is recognized by its second letter, or its third or fourth,
so a system call with a path takes a few nanoseconds longer by estimate; this has
not been measured. `/proc` keeps no copies: each read makes the text again. To read
`maps` in parts, the kernel remembers where the last read ended. The sizes of a
process in `stat`, `statm` and `status` are counted at the first read and kept up to date
from then on, for the 64 address spaces asked about last. `/sys` and `/proc` keep no thread, timer or interrupt. News are copied to
their listeners in the system call that sends them, so nothing waits in between;
they do not carry input.
