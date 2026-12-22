# Device lookup in `/sys`

`kernel/rust/src/syscall/system_files.rs` shows the devices the way Linux does,
so that libudev and libdrm find them. It always comes before a directory `/sys`
on the disk, and nothing in it can be changed.

- `devices/platform/simple-framebuffer.0/drm/card0` is the screen, as Linux calls
  a frame buffer of the firmware. It is there when `/dev/dri/card0` is.
- `devices/virtual/input/input0/event0` is the first keyboard or mouse, and so on.
  The place in the USB tree is not shown.
- `class/drm`, `class/input`, `bus/platform/devices` and `dev/char` have links to
  these. Every device has a `uevent` file and a link `subsystem`; `device` leads
  one step up.

Not shown: the abilities of input devices (`capabilities`), the connectors of the
screen, and all other hardware. Nothing announces changes.

`statfs` and `fstatfs` tell `/sys`, `/dev` and the disk apart, which libudev
checks. For the disk they read the free space from its superblock.

A path like `sys/class` works from the root directory and from descriptors of it.
Descriptors opened with `O_PATH` exist for directories of the disk and for
everything in `/sys`; they give no right to read.

## Latency

Programs look devices up when they start, not while they draw or read input. Any
other absolute path is recognized by its second letter, or its third or fourth,
so a system call with a path takes a few nanoseconds longer by estimate; this has
not been measured. `/sys` keeps no thread, timer or interrupt.
