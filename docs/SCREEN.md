# The screen

`kernel/rust/src/syscall/screen.rs` offers the frame buffer of the UEFI firmware
to programs as `/dev/dri/card0`, with the ioctls of Linux's DRM interface. It is
the display until the graphics card has a driver.

- There is one mode, the one that the firmware set, on one connector (3), one
  encoder (2) and one CRTC (1). Its 60 Hz are a guess, as the firmware does not
  tell the refresh rate.
- One primary plane (4) shows the picture. It always covers the whole screen
  and does not scale. Programs see it after they ask for all planes.
- The `DPMS` property of the connector switches the screen off, which only makes
  it black, and on again. The monitor itself stays on.
- Dumb buffers have 32 bits per pixel. They come from memory that is set aside
  before the first program starts: room for four pictures of 1920 by 1080, or
  less if the machine has no free range that large. A buffer's memory is used
  again only when it has no handle, no descriptor, no frame description and no
  mapping in any process.
- A buffer can become a file descriptor (PRIME), which another program or another
  open file of the card turns into a handle. It can also be mapped itself, always
  for reading and writing.
- `MAP_SHARED` mappings of a buffer are its own memory, cached like all other.
- The first open file is the master. Only the master changes the screen; when
  it is closed, another one can become the master.
- Removing the picture that is shown, or closing its file, makes the screen
  black.

## Latency

`SETCRTC`, `PAGE_FLIP` and `DIRTYFB` copy the picture to the frame buffer before
they return, and the event of a flip is there at once. Nothing waits for a
refresh, because nothing reports one. So a picture is never held back or queued,
but it can tear, and a program that draws after each event is not paced.

The copy is the cost. The frame buffer is mapped write-combining: the processor
collects neighboring stores and sends them together, and a fence after each copy
sends what is left, so nothing waits in the processor. `DIRTYFB` with rectangles
copies only what changed. The cost on the target PC has not been measured.

More planes, atomic mode setting, a hardware pointer and modifiers are not offered,
and programs that ask are told so.
