# Sound

A headset or other USB sound card plays what programs write to `/dev/snd/pcmC0D0p`,
with the ioctls of Linux's ALSA interface. `/dev/snd/controlC0` describes the card.
Both exist only while such a device is plugged in, and only the first one is used.

- `kernel/rust/src/bus/xhci/audio.rs` reads what the device can play (USB Audio
  Class 1) and gives its packets to the USB controller.
- `kernel/rust/src/syscall/sound.rs` is the interface for programs.

There is one format: 48000 frames a second, two channels, 16 bits. A program or its
sound library has to convert everything else. The buffer has 96 to 16384
frames (2 to 341 ms), and a period has at least 48 (1 ms).

Programs write with `SNDRV_PCM_IOCTL_WRITEI_FRAMES`, or map the buffer and tell the
kernel how far they wrote (`SYNC_PTR`). The pages with the state and the positions
cannot be mapped; alsa-lib then asks with an ioctl. `poll` and `epoll` tell when there is
room. Starting, stopping, draining, rewinding and the thresholds work as on Linux;
pausing and starting streams together do not. The speaker can be opened once at a
time: the next one gets `EBUSY` at once, also if it would wait on Linux. When the device
is pulled out, every call fails with `ENODEV`.

Missing: the microphone, the volume and mute of the device, USB Audio Class 2, and the
feedback with which some devices ask for a little more or less sound.

## Latency

The controller reads the program's sound directly from the buffer, one packet for each
millisecond, so the kernel copies nothing a second time and adds no buffer of its own.
The delay is what the program keeps in the buffer, plus the
millisecond of a USB packet. Sound can be changed in the buffer until shortly
before it is played. A last packet that is not full waits for more sound until everything
before it was played.

After a stop, choosing the format and `PREPARE` wait until the controller no longer reads
the buffer. Otherwise the first new sound could be heard too early.

A waiting program is woken when there is room for as much as it asked for, not for
each packet.

`make busybox-test` plays a pattern in both ways and compares every frame with the
recording of QEMU's USB sound card. `make debian-test` does the same with Debian's
`aplay`, which plays directly on `hw:0,0`. The usual device of alsa-lib, `default`, mixes the
sound of several programs in shared memory (System V), which the kernel does not have.
