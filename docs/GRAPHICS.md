# Graphics cards

`kernel/rust/src/gpu/` is for cards that draw by themselves. Programs cannot use it
yet: pictures reach the screen as described in [SCREEN.md](SCREEN.md), and the
processor draws them.

## The emulator's card

QEMU's virtio graphics card passes drawing on to the computer that emulates. The target
PC does not have it. It is there to develop and test what all cards share, before the
driver for the GTX 1660 SUPER, which no emulator has.

- `virtio.rs`: how the card is started, and the requests that it knows.
- `kernel.rs`: its registers and memory, and its start.
- `bus/virtio.rs`: the queues, which the network card of the emulator uses too.

`bus/pci.rs` finds the card and where the parts of its registers are. All of them must
be in one window. Like those of the other devices, they are claimed and mapped before
the kernel uses its own page tables, and are reached only there. A card that draws only
flat pictures, or whose queue is shorter than 256 entries, is not used.

The start asks which languages for drawing the card understands: 1 and 2 are OpenGL, 4
is Vulkan. The kernel does not know these languages. It only has to pass on what a
program's graphics library writes.

## Tests

`make busybox-test` has such a card, which also shows the picture of the firmware.
QEMU draws with OpenGL in a window on a virtual screen (`tools/virtual_screen.py`), where
the processor does the work, so it needs no graphics card itself. It needs the
packages that `BOOTSTRAP_INCLUDE_GRAPHICS=1 tools/bootstrap_toolchain.sh` names.
