# Sound

A headset or other USB sound card plays what programs write to `/dev/snd/pcmC0D0p`,
and its microphone is recorded through `/dev/snd/pcmC0D0c`, with the ioctls of Linux's
ALSA interface. `/dev/snd/controlC0` describes the card. These files exist only while
such a device is plugged in. The first device that plays and the first one that
records are used; together they are one card.

- `kernel/rust/src/bus/xhci/audio.rs` reads what the device can play and record (USB
  Audio Class 1) and exchanges its packets with the USB controller.
- `kernel/rust/src/syscall/sound.rs` is the interface for programs.

There is one format: 48000 frames a second, two channels, 16 bits. A program or its
sound library has to convert everything else. A microphone may have one channel, which
is then heard on both sides, but it needs the same rate and 16 bits. The buffer has 96 to 16384
frames (2 to 341 ms), and a period has at least 48 (1 ms).

Programs write with `SNDRV_PCM_IOCTL_WRITEI_FRAMES` and read with
`SNDRV_PCM_IOCTL_READI_FRAMES`, or map the buffer and tell the kernel how far they are
(`SYNC_PTR`). The pages with the state and the positions
cannot be mapped; alsa-lib then asks with an ioctl. `poll` and `epoll` tell when there is
room, or something to read. Starting, stopping, draining, rewinding and the thresholds work as on Linux;
pausing and starting streams together do not. The speaker and the microphone can each be opened once at a
time: the next one gets `EBUSY` at once, also if it would wait on Linux. When the device
is pulled out, every call fails with `ENODEV`.

Missing: the volume and mute of the device, microphones with another rate or more bits,
USB Audio Class 2, and the feedback with which some devices ask for a little more or less sound.

## Latency

The controller reads the program's sound directly from the buffer, one packet for each
millisecond, so the kernel copies nothing a second time and adds no buffer of its own.
The delay is what the program keeps in the buffer, plus the
millisecond of a USB packet. Sound can be changed in the buffer until shortly
before it is played. A last packet that is not full waits for more sound until everything
before it was played.

After a stop, choosing the format and `PREPARE` wait until the controller no longer reads
the buffer. Otherwise the first new sound could be heard too early.

A microphone sends one packet each millisecond, and decides itself how much is in it. So
each packet has a place of its own, from which the kernel copies it into the buffer as
soon as it learns that the packet is there. The delay is that millisecond, and what the program
waits for: at least a period of 1 ms.

A waiting program is woken when there is as much room or sound as it asked for, not for
each packet.

`make busybox-test` plays a pattern in both ways and compares every frame with the
recording of QEMU's USB sound card. QEMU has no USB microphone, so the test is one itself
(`tools/usb_microphone.py`, through `usb-redir`). Its frames have numbers, and the program
that records them checks that only whole packets are lost, which happens when the test's
computer is busy. `make debian-test` does the same with Debian's
`aplay` and `arecord`, directly on `hw:0,0`. The usual device of alsa-lib, `default`, mixes the
sound of several programs in System V memory. That fails, because it needs ALSA's timer
(`/dev/snd/timer`), which the kernel does not have.

Programs that play at the same time need PipeWire, which takes the sound card and mixes
them. It runs unchanged, with WirePlumber, which finds the card through the udev service, and
pipewire-pulse, which offers the interface of PulseAudio that Firefox uses. `make
debian-test` lets a page in Firefox play the pattern this way. PipeWire's
threads for sound have a real-time priority, which the user needs a limit for (`rtprio` in
`/etc/security/limits.d`), so they run before all ordinary programs ([PROCESSORS.md](PROCESSORS.md)).
