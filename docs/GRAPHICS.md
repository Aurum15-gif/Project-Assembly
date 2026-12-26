# Graphics cards

`kernel/rust/src/gpu/` is for cards that draw by themselves. Programs give them work
through `/dev/dri/renderD128`. What they draw does not reach the screen by itself:
[SCREEN.md](SCREEN.md) describes how pictures get there.

## The emulator's card

QEMU's virtio graphics card passes drawing on to the computer that emulates. The target
PC does not have it. It is there to develop and test what all cards share, before the
driver for the GTX 1660 SUPER, which no emulator has ([below](#the-target-pcs-card)).

- `virtio.rs`: how the card is started, and the requests that it knows.
- `requests.rs`: the requests that the card is working on.
- `fence.rs`: descriptors for finished work.
- `render.rs`: the device file, with the ioctls of Linux's `virtio_gpu` driver.
- `kernel.rs`: its registers and memory, its start, and the connection to the rest of
  the kernel.
- `bus/virtio.rs`: the queues, which the network card of the emulator uses too.

`bus/pci.rs` finds the card and where the parts of its registers are. All of them must
be in one window. Like those of the other devices, they are claimed and mapped before
the kernel uses its own page tables, and are reached only there. A card that draws only
flat pictures, or whose queue is shorter than 256 entries, is not used.

The start asks which languages for drawing the card understands: 1 and 2 are OpenGL, 4
is Vulkan. The kernel does not know these languages. It only has to pass on what a
program's graphics library writes. The descriptions of the languages are read at the start.

## The device file

- Each open file has a context on the card, made for its first request. A program can choose
  the language before that.
- A buffer is memory that programs map with `MAP_SHARED`, and an object on the card. The card
  copies between them only when it is told to. Its pages are made at once, 128 MiB
  at most, and there can be 1024 buffers. They are ordinary memory, cached like all other.
- Work goes to the card at once, in the system call that brings it, without a queue of the
  kernel in between. At most 256 pages and messages are on their way. A program that
  sends more waits until the card has finished some.
- Waiting for a buffer ends after 15 seconds with `EBUSY`, as on Linux. The kernel looks by
  itself whether the card is done, whenever it looks for other news, so no
  interrupt has to arrive first.
- The memory of a closed buffer is free when the card has confirmed that it does not
  use it any more, and no program maps it. When a program ends, the kernel tells the card
  about its buffers little by little and does not wait for that.

- A descriptor (PRIME, dma-buf) gives a buffer to other open files of the card, also in other
  programs. The handle is the same number there. A desktop draws with the pictures of its programs
  this way without copying them. The buffer stays until no file and no descriptor has it. A
  descriptor can be mapped too, and is ready when the card has finished all work on the buffer.
  The screen's buffers and those of the card do not mix.
- A program can ask for a descriptor that tells when its work is finished (`fence.rs`, a sync file).
  Others can wait for it with `poll`, and two can be joined into one, which stands for at most 8
  pieces of unfinished work. The card does everything in the order in which it was sent, so work that
  should come after such a descriptor goes to the card at once and does not wait in the kernel.
- A context can have up to 64 queues. Work in one of them can end before earlier work in another.
  Then a program that wants to come after a descriptor waits in the kernel until it is ready.
- Vulkan's buffers are in memory of the card. If the program wants to map one, the card shows
  it in a window that `bus/pci.rs` finds: 256 MiB at most, in parts of 64 KiB. Program and card use
  the same bytes there, so nothing is copied. The kernel itself does not reach this window. A part of it is
  free again when no program maps it.

Not there yet: showing a buffer on the screen, and buffers of the card that are also ordinary
memory.

`/sys` shows the card at its place on the PCI bus, with its vendor and device numbers
([SYS.md](SYS.md)). Mesa needs that to choose its driver. With it, programs draw with
OpenGL into pictures of their own.

## The target PC's card

NVIDIA's open kernel modules know the GTX 1660 SUPER. Their core is the same on every
system. `tools/build_nvidia_driver.sh` downloads a fixed version, builds it and links it with the
layer in `drivers/nvidia/`, which gives the core what it expects from an operating system. The
layer is in C, because it uses the large records of NVIDIA's headers. The user-space libraries
must have the same version as the core.

The driver is a file of its own, `nvidia.ko`, because the kernel image has no room for it. An
administrator loads it with `insmod`, as on Linux, but it is an ordinary program file with
a fixed address, and Linux's own modules do not work. `kernel/rust/src/driver/` loads it:

- Its code, data, stack and memory are in page tables of its own, in the last 2 GiB. Programs
  never have them in theirs. Its code cannot be written, and its data not executed.
- It gets a few functions of the kernel (`drivers/kernel.h`): messages, time, pages, random
  numbers, who calls, copies from and to the memory of the calling program, files of the disk,
  where the firmware's picture is, and the card: its
  place on the bus, its PCI registers below 256, and its own registers and memory in the
  driver's page tables. A change of that record needs a new version number.
- Memory that the card uses too (`shared.c`) has 510 GiB of addresses below the program, so it can be as
  large as the computer's memory. It comes from the pages that programs also use, cleared, with
  real addresses in a row where the card needs that. The processor keeps no copies of it if the core asks for
  that. Nothing translates addresses between the card and memory, so the card could reach
  all of it.
- It runs on whichever processor is in the kernel for a program, with interrupts off, and each call runs to its end. It
  is told that there is one processor, and never runs twice at the same time. So its
  locks never wait: whoever finds one taken would wait for itself, and the driver stops.
- What it wants to do later (`work.c`) waits in a schedule that it shares with the kernel: a
  time for its timers and queued work, and a word that the card sets to 1 when it needs attention. Such
  a message is an ordinary write, and memory can receive it as well as the processor. The kernel looks
  at both between two programs, and every millisecond while one computes, and
  calls the driver only if there is something. A look is two reads from memory.
- It stays until the computer is turned off. If its start fails, all its memory is freed.

`drivers/nvidia/absent.h` lists what the core can call and the layer does not have yet. Such a
call stops the computer with the name. `entries.txt` lists the functions of the core that the
layer calls; everything that they do not need is left out.

`/dev/nvidiactl` is there as soon as the driver is loaded. NVIDIA's libraries compare their
version with it, become clients of the core and ask for cards (`programs.c`). Their requests go
to the core as they are; the kernel only knows which open file they belong to. No page
tables hold both the driver and a program, so what they exchange crosses in 16 pages of the
kernel, and a program that names memory it may not use gets an error.

When it starts, the driver looks for the card (`card.c`). The core reads from its registers which
one it is and prepares for it, and the driver prints what it found. Finding the sizes of its windows
turns the card's memory off for a moment.

If there is a card, it has the device file `/dev/nvidia0`, and the first program that opens it starts the
card (`start.c`). The card's own processor runs most of NVIDIA's driver. That firmware is the file
`/lib/firmware/nvidia/595.112.07/gsp_tu10x.bin` on the disk, about 30 MB, which Ubuntu has in the package
`nvidia-firmware-595-595.112.07`; Project Rust does not contain it. The core is told where the picture of the
computer's firmware is, so that it stays. The start is one call, so everything else in the computer
waits until it is done, once. The card then runs until the computer is turned off, which spares programs later
starts. During the start, the core asks the card for a signal and waits for it in short steps. The kernel would
report it only after the call, so the driver looks for it itself in each step (`check.c`). If the start fails, opening the file fails with `EIO`, the log says why, and the next program tries again.

A program maps memory of the card, or memory that the card shares with it, in two steps (`map.c`). The core says for an open
file what it stands for, and `mmap` of that file then puts those pages into the program's page
tables, as long as the driver says and with the same caching as the driver's own view. From then on neither the kernel nor the
driver has a part in the program's reads and writes. Shared memory stays until neither the
driver nor a program has it. The kernel's own view of memory is cached, so it does not touch pages that are not.

The driver tells the kernel when it has news for an open file, such as finished work of the card. That
wakes programs that wait for it with `poll`, `select` or `epoll`, and a look at the file costs no call of the
driver. News without content counts as read once a program has heard of it.

Programs draw on the target PC with NVIDIA's own Vulkan library. It needs `libEGL.so.1` to find the card, even
without a desktop.

A second part of NVIDIA's driver shows pictures on the monitor (`nvidia-modeset`, built from the same source and linked into
`nvidia.ko`). Programs reach it through `/dev/nvidia-modeset`. NVIDIA's Vulkan library uses it when a program
takes the monitor for itself (`VK_KHR_display`). `screen.c` gives that part what it expects from an operating
system, and `later.c` its timers. It
starts with the driver and leaves the monitor alone until a program asks for it. Then:

- The card reads the program's picture from its own memory, and a new picture only changes an address, so the kernel
  copies nothing and no picture waits longer than until the monitor's next refresh.
- Changing the mode is one call, so everything else in the computer waits until it is done. Showing the next picture
  in the same mode does not need that.
- The kernel still draws into the picture of the firmware, which nobody sees meanwhile. When the program closes the file, the
  driver shows that picture again.

What this does on the target PC has not been tried yet (`make usb-stick` does). `/dev/dri/card0` still shows only the picture of the
firmware, so a desktop does not use this part.

Only `root` and its group can open the files while a request can still reach something from
`absent.h`.

The card can also use a program's own memory (`os_lock_user_pages` in `shared.c`). Its pages get their frames, and
the kernel marks them in the program's page tables: such a frame is never replaced by a copy, so a new process
gets its own copies at once. The frames stay until the card leaves them, even if the program unmaps them or
ends. Pages of a mapped file are refused, because the file's contents can move.

## Tests

`tools/test_nvidia_layer.sh` (in `make check-boot`) tests the layer's own printing, memory and timers, and that a signal
reaches the core during its check.
`make busybox-test` loads the driver without a card, and a program uses its device files as
NVIDIA's libraries do. No emulated card has the registers of NVIDIA's, so the core can only meet a
real one on the target PC.

`cargo test` runs `fence.rs`, `render.rs` and `requests.rs` against a model of the card's side of the
queue. `make busybox-test` has such a card, which also shows the picture of the firmware.
QEMU draws with OpenGL in a window on a virtual screen (`tools/virtual_screen.py`), where
the processor does the work, so it needs no graphics card itself. It needs the
packages that `BOOTSTRAP_INCLUDE_GRAPHICS=1 tools/bootstrap_toolchain.sh` names. A program
lets the card fill a picture with a color and compares every pixel, while a second one
does the same with another color. Each also hands its picture to another open file.

`make debian-test` starts Debian a second time with this card. Its desktop on the
screen must work as without the card. A second desktop without a screen must draw with the
card (Mesa calls it `virgl`), and so must a program in a window, which hands over its frames as
buffers of the card.

`make debian-vulkan-test` does the same and then draws with Vulkan. It needs QEMU 9.2 or newer with
the server of virglrenderer (`virgl-server`), and a Vulkan driver on the computer that emulates.
The workflow uses Ubuntu 26.04 in a container for it. There the processor draws, and Mesa
needs `/dev/udmabuf` for that. `vkcube` must find the card (Mesa calls it `Virtio-GPU Venus`) and show 100
frames on the desktop without a screen, which gets them as buffers of the card. Then the
harness looks at the screen, where a second cube must turn. That desktop draws with the processor and gets
copies. Mesa comes from Debian's backports, because the one of bookworm has no such driver.
