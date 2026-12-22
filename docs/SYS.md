# Device lookup in `/sys`

`kernel/rust/src/syscall/system_files.rs` shows the devices the way Linux does,
so that libudev and libdrm find them. It always comes before a directory `/sys`
on the disk. Nothing in it can be changed; root can write to the `uevent` files.

- `devices/platform/simple-framebuffer.0/drm/card0` is the screen, as Linux calls
  a frame buffer of the firmware. It is there when `/dev/dri/card0` is.
- `devices/virtual/input/input0/event0` is the first keyboard or mouse, and so on.
  The place in the USB tree is not shown.
- `class/drm`, `class/input`, `bus/platform/devices` and `dev/char` have links to
  these. Every device has a `uevent` file and a link `subsystem`; `device` leads
  one step up.

`input0/capabilities` and `properties` tell what a keyboard or mouse can send, in
the format of Linux. `modalias`, `phys` and `uniq` are not shown.

Not shown: the connectors of the screen, and all other hardware.

## News about devices

Netlink sockets of the family `NETLINK_KOBJECT_UEVENT`
(`kernel/rust/src/syscall/sockets.rs`) carry news about devices; the other
netlink families do not exist. When root writes an action such as `add` or `change` to a
`uevent` file, optionally with a UUID and further facts, the kernel sends the
message that Linux sends to group 1. That is how the udev service learns about
devices that were there before it. A keyboard or mouse that is
plugged in or pulled out later is announced on its own, without a UUID.

Programs run by root can send to groups and to single sockets, as the udev service
does. Each socket holds 16 KiB; when a message does not fit, the listener gets
`ENOBUFS` once. A filter (`SO_ATTACH_FILTER`, classic BPF, at most 512 steps,
`packet_filter.rs`) can drop or shorten messages; it cannot ask for facts outside
the message.

`statfs` and `fstatfs` tell `/sys`, `/dev` and the disk apart, which libudev
checks. For the disk they read the free space from its superblock.

A path like `sys/class` works from the root directory and from descriptors of it.
A link on the disk may lead to a file or directory in `/sys`, `/dev`, `/proc/net`
or `/proc/self/fd`, if it is the last part of the path and holds an absolute path.
This is looked up only after the disk did not find a path, so only paths that do
not exist take longer: the disk is asked a second time.

Descriptors opened with `O_PATH` exist for directories of the disk and for
everything in `/sys`; they give no right to read.

## Latency

Programs look devices up when they start, not while they draw or read input. Any
other absolute path is recognized by its second letter, or its third or fourth,
so a system call with a path takes a few nanoseconds longer by estimate; this has
not been measured. `/sys` keeps no thread, timer or interrupt. News are copied to
their listeners in the system call that sends them, so nothing waits in between;
they do not carry input.
